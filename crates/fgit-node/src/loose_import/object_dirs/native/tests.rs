use super::*;
use std::cell::Cell;
use std::sync::atomic::{AtomicU64, Ordering};

static NEXT: AtomicU64 = AtomicU64::new(0);

struct Scratch(PathBuf);

impl Scratch {
    fn new() -> Self {
        let path = std::env::temp_dir().join(format!(
            "fg-alternate-pins-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir_all(&path).unwrap();
        Self(fs::canonicalize(path).unwrap())
    }

    fn directory(&self, name: &str) -> PathBuf {
        let path = self.0.join(name);
        fs::create_dir_all(&path).unwrap();
        path
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn alternates(directory: &Path, contents: impl AsRef<[u8]>) -> PathBuf {
    let path = directory.join("info/alternates");
    fs::create_dir_all(path.parent().unwrap()).unwrap();
    fs::write(&path, contents).unwrap();
    path
}

#[test]
fn stable_relative_cycle_is_one_pinned_inventory() {
    let scratch = Scratch::new();
    let primary = scratch.directory("primary");
    let donor = scratch.directory("donor");
    alternates(&primary, "../donor\n../donor/./\n");
    alternates(&donor, "../primary\n");
    let mut live = || true;
    let control = ImportControl::new(&mut live);
    let inventory = ObjectDirectories::resolve(&primary, &control).unwrap();
    assert_eq!(
        inventory.paths().collect::<Vec<_>>(),
        [primary.as_path(), donor.as_path()]
    );
    inventory.revalidate(&control).unwrap();
}

#[test]
fn control_bytes_or_inode_and_directory_substitution_refuse() {
    for change in 0..4 {
        let scratch = Scratch::new();
        let primary = scratch.directory("primary");
        let donor = scratch.directory("donor");
        alternates(&primary, "../donor\n");
        let path = alternates(&donor, "#original\n");
        let mut live = || true;
        let control = ImportControl::new(&mut live);
        let inventory = ObjectDirectories::resolve(&primary, &control).unwrap();
        inventory.revalidate(&control).unwrap();
        match change {
            0 => fs::write(&path, "#modified\n").unwrap(),
            1 => {
                fs::rename(&path, path.with_extension("retired")).unwrap();
                fs::write(&path, "#original\n").unwrap();
            }
            2 => {
                fs::rename(donor.join("info"), donor.join("retired-info")).unwrap();
                alternates(&donor, "#original\n");
            }
            _ => {
                fs::rename(&donor, scratch.0.join("retired-donor")).unwrap();
                fs::create_dir(&donor).unwrap();
                alternates(&donor, "#original\n");
            }
        }
        assert!(
            matches!(
                inventory.revalidate(&control),
                Err(LooseGitImportRefusal::SourceLayoutChanged(_))
            ),
            "change: {change}"
        );
        // A fresh, independently bounded attempt can select the changed source.
        ObjectDirectories::resolve(&primary, &control)
            .unwrap()
            .revalidate(&control)
            .unwrap();
    }
}

#[test]
fn new_or_removed_controls_refuse_before_following_new_targets() {
    for change in 0..3 {
        let scratch = Scratch::new();
        let primary = scratch.directory("primary");
        if change == 1 {
            fs::create_dir(primary.join("info")).unwrap();
        }
        if change == 2 {
            alternates(&primary, "");
        }
        let mut live = || true;
        let control = ImportControl::new(&mut live);
        let inventory = ObjectDirectories::resolve(&primary, &control).unwrap();
        if change == 2 {
            fs::remove_file(primary.join("info/alternates")).unwrap();
        } else {
            alternates(&primary, "../does-not-exist\n");
        }
        assert!(matches!(
            inventory.revalidate(&control),
            Err(LooseGitImportRefusal::SourceLayoutChanged(_))
        ));
    }
}

#[test]
fn aggregate_control_bytes_share_one_exact_allowance() {
    let scratch = Scratch::new();
    let primary = scratch.directory("primary");
    let mut listing = String::new();
    let mut donors = Vec::new();
    for ordinal in 0..16 {
        let name = format!("donor-{ordinal}");
        donors.push(scratch.directory(&name));
        let _ = std::fmt::Write::write_fmt(&mut listing, format_args!("../{name}\n"));
    }
    alternates(&primary, &listing);
    let mut remaining = MAX_TOTAL_CONTROL_BYTES as usize - listing.len();
    for donor in &donors {
        let length = remaining.min(MAX_CONTROL_BYTES as usize);
        let bytes = vec![b'#'; length];
        alternates(donor, bytes);
        remaining -= length;
    }
    assert_eq!(remaining, 0);
    let mut live = || true;
    let control = ImportControl::new(&mut live);
    let inventory = ObjectDirectories::resolve(&primary, &control).unwrap();
    inventory.revalidate(&control).unwrap();

    let last = donors.last().unwrap().join("info/alternates");
    let mut extra = fs::read(&last).unwrap();
    extra.push(b'#');
    fs::write(&last, extra).unwrap();
    assert!(matches!(
        ObjectDirectories::resolve(&primary, &control),
        Err(LooseGitImportRefusal::DirectoryInputBytesExceeded {
            limit: MAX_TOTAL_CONTROL_BYTES,
            observed,
            ..
        }) if observed == MAX_TOTAL_CONTROL_BYTES + 1
    ));
}

#[test]
fn directories_information_and_control_files_cannot_be_symlinks() {
    for component in 0..3 {
        let scratch = Scratch::new();
        let primary = scratch.directory("primary");
        let donor = scratch.directory("donor");
        let mut live = || true;
        let control = ImportControl::new(&mut live);
        match component {
            0 => {
                let alias = scratch.0.join("alias");
                std::os::unix::fs::symlink(&donor, &alias).unwrap();
                alternates(&primary, "../alias\n");
            }
            1 => std::os::unix::fs::symlink(&donor, primary.join("info")).unwrap(),
            _ => {
                fs::create_dir(primary.join("info")).unwrap();
                let target = scratch.0.join("control");
                fs::write(&target, "").unwrap();
                std::os::unix::fs::symlink(target, primary.join("info/alternates")).unwrap();
            }
        }
        assert!(matches!(
            ObjectDirectories::resolve(&primary, &control),
            Err(LooseGitImportRefusal::SymbolicLink(_))
        ));
    }
}

#[test]
fn discovery_and_revalidation_obey_the_original_sticky_control() {
    let scratch = Scratch::new();
    let primary = scratch.directory("primary");
    let live = Cell::new(true);
    let mut deadline = || live.get();
    let control = ImportControl::new(&mut deadline);
    let inventory = ObjectDirectories::resolve(&primary, &control).unwrap();
    live.set(false);
    for revalidate in [true, false] {
        let result = if revalidate {
            inventory.revalidate(&control)
        } else {
            ObjectDirectories::resolve(&primary, &control).map(|_| ())
        };
        assert!(matches!(
            result,
            Err(LooseGitImportRefusal::Interrupted {
                code: fgit_types::RefusalCode::CancellationInProgress,
                ..
            })
        ));
        live.set(true);
    }
}
