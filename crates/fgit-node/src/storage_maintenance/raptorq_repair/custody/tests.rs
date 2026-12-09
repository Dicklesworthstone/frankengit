use super::*;
use std::fs;
use std::os::unix::fs::symlink;
use std::sync::atomic::{AtomicU64, Ordering};

static NEXT: AtomicU64 = AtomicU64::new(0);

struct Scratch(PathBuf);

impl Scratch {
    fn new() -> Self {
        let root = std::env::temp_dir().join(format!(
            "fg-raptor-custody-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed),
        ));
        fs::create_dir(&root).unwrap();
        Self(root)
    }

    fn custody(&self) -> PathBuf {
        self.0.join("maintenance/raptorq")
    }

    fn inventory(&self) -> ProtectedInventory {
        ProtectedInventory::open(&self.0, &self.custody(), &mut || true)
            .unwrap()
            .unwrap()
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn name(ordinal: usize) -> String {
    format!("{ordinal:064x}.rq")
}

#[test]
fn missing_custody_is_empty_but_unreadable_and_redirected_custody_refuse() {
    let scratch = Scratch::new();
    assert!(
        ProtectedInventory::open(&scratch.0, &scratch.custody(), &mut || true)
            .unwrap()
            .is_none()
    );
    assert!(!scratch.0.join("maintenance").exists());
    fs::write(scratch.0.join("maintenance"), b"not a directory").unwrap();
    assert!(ProtectedInventory::open(&scratch.0, &scratch.custody(), &mut || true).is_err());
    fs::remove_file(scratch.0.join("maintenance")).unwrap();
    let outside = scratch.0.join("outside");
    fs::create_dir(&outside).unwrap();
    symlink(&outside, scratch.0.join("maintenance")).unwrap();
    assert!(ProtectedInventory::open(&scratch.0, &scratch.custody(), &mut || true).is_err());
    assert_eq!(fs::read_dir(&outside).unwrap().count(), 0);
}

#[test]
fn inventory_has_stable_order_and_refuses_aliases_and_malformed_owned_names() {
    let scratch = Scratch::new();
    fs::create_dir_all(scratch.custody()).unwrap();
    for ordinal in [9, 1, 5] {
        fs::write(scratch.custody().join(name(ordinal)), [ordinal as u8]).unwrap();
    }
    fs::write(scratch.custody().join("unowned"), b"ignored").unwrap();
    let inventory = scratch.inventory();
    assert_eq!(
        inventory
            .entries()
            .iter()
            .map(|(_, name)| name.as_str())
            .collect::<Vec<_>>(),
        [name(1), name(5), name(9)]
            .iter()
            .map(String::as_str)
            .collect::<Vec<_>>(),
    );
    assert_eq!(inventory.read_bundle(&name(5), &mut || true).unwrap(), [5]);
    assert!(inventory.read_bundle(&name(6), &mut || true).is_err());
    fs::write(scratch.custody().join("invalid.rq"), b"corrupt name").unwrap();
    assert!(matches!(
        ProtectedInventory::open(&scratch.0, &scratch.custody(), &mut || true),
        Err(StorageMaintenanceRefusal::InvalidQuery(_))
    ));
    fs::remove_file(scratch.custody().join("invalid.rq")).unwrap();
    fs::write(
        scratch.custody().join(format!("{}.rq", "ab".repeat(32))),
        b"one",
    )
    .unwrap();
    fs::write(
        scratch.custody().join(format!("{}.rq", "AB".repeat(32))),
        b"alias",
    )
    .unwrap();
    assert!(matches!(
        ProtectedInventory::open(&scratch.0, &scratch.custody(), &mut || true),
        Err(StorageMaintenanceRefusal::Scrub(
            fgit_repair::ScrubRefusal::DuplicateTarget
        ))
    ));
}

#[test]
fn full_inventory_boundary_preserves_permitted_twin_and_never_returns_a_prefix() {
    let scratch = Scratch::new();
    fs::create_dir_all(scratch.custody()).unwrap();
    fs::write(scratch.custody().join(name(1)), b"selected").unwrap();
    let maximum_entries = 16;
    for ordinal in 1..maximum_entries {
        fs::write(scratch.custody().join(format!("unknown-{ordinal}")), []).unwrap();
    }
    let inventory = || {
        ProtectedInventory::open_bounded(
            &scratch.0,
            &scratch.custody(),
            maximum_entries,
            MAX_CUSTODY_METADATA_BYTES,
            &mut || true,
        )
    };
    let complete = inventory().unwrap().unwrap();
    assert_eq!(complete.entries().len(), 1);
    assert_eq!(complete.scanned_entries(), maximum_entries);
    fs::write(scratch.custody().join("one-entry-too-many"), []).unwrap();
    assert!(matches!(
        inventory(),
        Err(StorageMaintenanceRefusal::Io {
            operation: "inventory_raptorq_bundles",
            ..
        })
    ));
    fs::remove_file(scratch.custody().join("one-entry-too-many")).unwrap();
    assert_eq!(inventory().unwrap().unwrap().entries().len(), 1);
}

#[test]
fn more_than_4096_real_bundles_have_a_complete_ordered_bounded_inventory() {
    let scratch = Scratch::new();
    fs::create_dir_all(scratch.custody()).unwrap();
    let count = 4097;
    for ordinal in (1..=count).rev() {
        fs::write(scratch.custody().join(name(ordinal)), ordinal.to_le_bytes()).unwrap();
    }
    fs::write(scratch.custody().join("unowned"), []).unwrap();
    let inventory = scratch.inventory();
    assert_eq!(inventory.entries().len(), count);
    assert_eq!(inventory.scanned_entries(), count + 1);
    assert!(inventory.scanned_entries() < MAX_CUSTODY_ENTRIES);
    assert!(inventory.metadata_bytes() <= MAX_CUSTODY_METADATA_BYTES);
    assert_eq!(
        inventory.metadata_bytes(),
        inventory.entries.capacity() * std::mem::size_of::<(SegmentManifestId, String)>()
            + inventory
                .entries
                .iter()
                .map(|entry| entry.1.capacity())
                .sum::<usize>()
    );
    assert!(
        inventory
            .entries()
            .windows(2)
            .all(|pair| pair[0].0 < pair[1].0)
    );
    assert_eq!(inventory.entries()[0].1, name(1));
    assert_eq!(inventory.entries()[count - 1].1, name(count));
    assert_eq!(
        inventory.read_bundle(&name(1), &mut || true).unwrap(),
        1_usize.to_le_bytes()
    );
    assert_eq!(
        inventory.read_bundle(&name(count), &mut || true).unwrap(),
        count.to_le_bytes()
    );
    inventory.verify_unchanged(&mut || true).unwrap();

    // A malformed late name must invalidate the complete walk, rather than be
    // hidden by the old 4096 boundary or a page size.
    fs::write(scratch.custody().join("invalid-late.rq"), []).unwrap();
    assert!(matches!(
        ProtectedInventory::open(&scratch.0, &scratch.custody(), &mut || true),
        Err(StorageMaintenanceRefusal::InvalidQuery(_))
    ));
    fs::remove_file(scratch.custody().join("invalid-late.rq")).unwrap();
    fs::write(scratch.custody().join(format!("{:064X}.rq", 0xab)), []).unwrap();
    assert!(matches!(
        ProtectedInventory::open(&scratch.0, &scratch.custody(), &mut || true),
        Err(StorageMaintenanceRefusal::Scrub(
            fgit_repair::ScrubRefusal::DuplicateTarget
        ))
    ));
}

#[test]
fn metadata_budget_counts_allocated_capacity_and_refuses_before_returning_a_prefix() {
    let scratch = Scratch::new();
    fs::create_dir_all(scratch.custody()).unwrap();
    fs::write(scratch.custody().join(name(1)), []).unwrap();
    let exact = std::mem::size_of::<(SegmentManifestId, String)>() + name(1).len();
    let inventory =
        ProtectedInventory::open_bounded(&scratch.0, &scratch.custody(), 1, exact, &mut || true)
            .unwrap()
            .unwrap();
    assert_eq!(inventory.metadata_bytes(), exact);
    assert!(matches!(
        ProtectedInventory::open_bounded(&scratch.0, &scratch.custody(), 1, exact - 1, &mut || {
            true
        },),
        Err(StorageMaintenanceRefusal::Io {
            operation: "inventory_raptorq_bundles",
            ..
        })
    ));
    for ordinal in [2, 3] {
        fs::write(scratch.custody().join(name(ordinal)), []).unwrap();
    }
    let inventory = scratch.inventory();
    assert!(inventory.entries.capacity() > inventory.entries().len());
    assert_eq!(
        inventory.metadata_bytes(),
        inventory.entries.capacity() * std::mem::size_of::<(SegmentManifestId, String)>()
            + inventory
                .entries
                .iter()
                .map(|entry| entry.1.capacity())
                .sum::<usize>()
    );
    assert!(matches!(
        ProtectedInventory::open_bounded(&scratch.0, &scratch.custody(), 3, exact, &mut || true,),
        Err(StorageMaintenanceRefusal::Io {
            operation: "inventory_raptorq_bundles",
            ..
        })
    ));
    assert_eq!(scratch.inventory().entries().len(), 3);
}

#[test]
fn reads_are_bounded_before_allocation_and_reject_links_and_special_files() {
    let scratch = Scratch::new();
    fs::create_dir_all(scratch.custody()).unwrap();
    let path = scratch.custody().join(name(1));
    let bytes = vec![0x5a; MAX_PROTECTED_BUNDLE_BYTES];
    fs::write(&path, &bytes).unwrap();
    assert_eq!(
        scratch
            .inventory()
            .read_bundle(&name(1), &mut || true)
            .unwrap(),
        bytes
    );
    File::options()
        .write(true)
        .open(&path)
        .unwrap()
        .set_len((MAX_PROTECTED_BUNDLE_BYTES + 1) as u64)
        .unwrap();
    assert!(matches!(
        scratch.inventory().read_bundle(&name(1), &mut || true),
        Err(StorageMaintenanceRefusal::Io {
            operation: "read_raptorq_bundle",
            ..
        })
    ));
    fs::remove_file(&path).unwrap();
    let retained = scratch.0.join("retained");
    fs::write(&retained, b"must not be read as repair custody").unwrap();
    symlink(&retained, &path).unwrap();
    assert!(
        scratch
            .inventory()
            .read_bundle(&name(1), &mut || true)
            .is_err()
    );
    fs::remove_file(&path).unwrap();
    fs::hard_link(&retained, &path).unwrap();
    assert!(
        scratch
            .inventory()
            .read_bundle(&name(1), &mut || true)
            .is_err()
    );
    fs::remove_file(&path).unwrap();
    #[cfg(target_os = "linux")]
    {
        rustix::fs::mknodat(
            rustix::fs::CWD,
            &path,
            rustix::fs::FileType::Fifo,
            rustix::fs::Mode::from_raw_mode(0o600),
            0,
        )
        .unwrap();
        assert!(
            scratch
                .inventory()
                .read_bundle(&name(1), &mut || true)
                .is_err()
        );
    }
    assert_eq!(
        fs::read(&retained).unwrap(),
        b"must not be read as repair custody"
    );
}

#[test]
fn changed_files_and_directories_refuse_even_when_replacement_bytes_match() {
    let scratch = Scratch::new();
    fs::create_dir_all(scratch.custody()).unwrap();
    let path = scratch.custody().join(name(1));
    fs::write(&path, b"original").unwrap();
    let inventory = scratch.inventory();
    let mut calls = 0;
    let read = inventory.read_bundle(&name(1), &mut || {
        calls += 1;
        if calls == 3 {
            fs::rename(&path, scratch.0.join("old-bundle")).unwrap();
            fs::write(&path, b"original").unwrap();
        }
        true
    });
    assert!(matches!(read, Err(StorageMaintenanceRefusal::Io { .. })));
    assert!(inventory.verify_unchanged(&mut || true).is_err());
    let inventory = scratch.inventory();
    fs::rename(scratch.custody(), scratch.0.join("old-custody")).unwrap();
    fs::create_dir(scratch.custody()).unwrap();
    fs::write(scratch.custody().join(name(1)), b"original").unwrap();
    assert!(inventory.verify_unchanged(&mut || true).is_err());
    assert_eq!(
        scratch
            .inventory()
            .read_bundle(&name(1), &mut || true)
            .unwrap(),
        b"original"
    );
}

#[test]
fn a_preflight_stamp_detects_later_in_place_changes_without_a_directory_change() {
    let scratch = Scratch::new();
    fs::create_dir_all(scratch.custody()).unwrap();
    let path = scratch.custody().join(name(1));
    fs::write(&path, b"original").unwrap();
    let inventory = scratch.inventory();
    let (bytes, stamp) = inventory
        .read_bundle_stamped(&name(1), &mut || true)
        .unwrap();
    assert_eq!(bytes, b"original");
    inventory
        .verify_bundle_unchanged(&name(1), &stamp, &mut || true)
        .unwrap();
    assert_eq!(
        inventory
            .read_bundle_stamped(&name(1), &mut || true)
            .unwrap()
            .1,
        stamp
    );

    // The directory remains the same. Change bytes in the existing inode and
    // give mtime a deterministic distinct value, without relying on clock ticks.
    fs::write(&path, b"replaced").unwrap();
    File::options()
        .write(true)
        .open(&path)
        .unwrap()
        .set_times(
            fs::FileTimes::new()
                .set_modified(std::time::UNIX_EPOCH + std::time::Duration::from_secs(1)),
        )
        .unwrap();
    inventory.verify_unchanged(&mut || true).unwrap();
    assert!(matches!(
        inventory.verify_bundle_unchanged(&name(1), &stamp, &mut || true),
        Err(StorageMaintenanceRefusal::Io {
            operation: "inspect_raptorq_bundle",
            ..
        })
    ));
    let (bytes, fresh) = inventory
        .read_bundle_stamped(&name(1), &mut || true)
        .unwrap();
    assert_eq!(bytes, b"replaced");
    assert_ne!(fresh, stamp);
    inventory
        .verify_bundle_unchanged(&name(1), &fresh, &mut || true)
        .unwrap();
}

#[test]
fn stamp_verification_rejects_wrong_membership_replacement_and_mid_check_mutation() {
    let scratch = Scratch::new();
    fs::create_dir_all(scratch.custody()).unwrap();
    let path = scratch.custody().join(name(1));
    fs::write(&path, b"original").unwrap();
    fs::write(scratch.custody().join(name(2)), b"original").unwrap();
    let inventory = scratch.inventory();
    let (_, stamp) = inventory
        .read_bundle_stamped(&name(1), &mut || true)
        .unwrap();
    assert!(
        inventory
            .verify_bundle_unchanged(&name(2), &stamp, &mut || true)
            .is_err()
    );
    assert!(
        inventory
            .verify_bundle_unchanged(&name(3), &stamp, &mut || true)
            .is_err()
    );
    let mut calls = 0;
    assert!(
        inventory
            .verify_bundle_unchanged(&name(1), &stamp, &mut || {
                calls += 1;
                if calls == 2 {
                    fs::write(&path, b"longer replacement").unwrap();
                }
                true
            })
            .is_err()
    );

    let (_, fresh) = inventory
        .read_bundle_stamped(&name(1), &mut || true)
        .unwrap();
    fs::rename(&path, scratch.0.join("old-bundle")).unwrap();
    fs::write(&path, b"longer replacement").unwrap();
    assert!(
        inventory
            .verify_bundle_unchanged(&name(1), &fresh, &mut || true)
            .is_err()
    );
    let fresh_inventory = scratch.inventory();
    let (_, fresh_stamp) = fresh_inventory
        .read_bundle_stamped(&name(1), &mut || true)
        .unwrap();
    fresh_inventory
        .verify_bundle_unchanged(&name(1), &fresh_stamp, &mut || true)
        .unwrap();
    assert!(matches!(
        fresh_inventory.verify_bundle_unchanged(&name(1), &fresh_stamp, &mut || false),
        Err(StorageMaintenanceRefusal::Cancelled)
    ));
}

#[test]
fn cancellation_during_inventory_and_chunked_read_returns_no_success() {
    let scratch = Scratch::new();
    fs::create_dir_all(scratch.custody()).unwrap();
    fs::write(
        scratch.custody().join(name(1)),
        vec![7; MAX_PROTECTED_BUNDLE_BYTES],
    )
    .unwrap();
    assert!(matches!(
        ProtectedInventory::open(&scratch.0, &scratch.custody(), &mut || false),
        Err(StorageMaintenanceRefusal::Cancelled)
    ));
    let inventory = scratch.inventory();
    let mut calls = 0;
    assert!(matches!(
        inventory.read_bundle(&name(1), &mut || {
            calls += 1;
            calls < 3
        }),
        Err(StorageMaintenanceRefusal::Cancelled)
    ));
    assert!(calls >= 3);
    assert_eq!(
        inventory.read_bundle(&name(1), &mut || true).unwrap().len(),
        MAX_PROTECTED_BUNDLE_BYTES
    );
}
