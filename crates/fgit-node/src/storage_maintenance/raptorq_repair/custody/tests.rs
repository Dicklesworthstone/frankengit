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
    for ordinal in 1..MAX_CUSTODY_ENTRIES {
        fs::write(scratch.custody().join(format!("unknown-{ordinal}")), []).unwrap();
    }
    assert_eq!(scratch.inventory().entries().len(), 1);
    fs::write(scratch.custody().join("one-entry-too-many"), []).unwrap();
    assert!(matches!(
        ProtectedInventory::open(&scratch.0, &scratch.custody(), &mut || true),
        Err(StorageMaintenanceRefusal::Io {
            operation: "inventory_raptorq_bundles",
            ..
        })
    ));
    fs::remove_file(scratch.custody().join("one-entry-too-many")).unwrap();
    assert_eq!(scratch.inventory().entries().len(), 1);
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
