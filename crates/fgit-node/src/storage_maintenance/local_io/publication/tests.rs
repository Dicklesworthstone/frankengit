use super::*;
use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

static NEXT: AtomicU64 = AtomicU64::new(0);

struct Scratch(PathBuf);

impl Scratch {
    fn new() -> Self {
        let path = std::env::temp_dir().join(format!(
            "fg-maintenance-publication-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed),
        ));
        fs::create_dir(&path).unwrap();
        Self(path)
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn temporary_files(directory: &Path) -> Vec<PathBuf> {
    fs::read_dir(directory)
        .unwrap()
        .map(|entry| entry.unwrap().path())
        .filter(|path| {
            path.file_name()
                .unwrap()
                .to_string_lossy()
                .starts_with(".tmp-")
        })
        .collect()
}

#[test]
fn creates_and_replaces_whole_private_bodies_without_staging_residue() {
    let root = Scratch::new();
    let path = root.0.join("maintenance/raptorq/bundle.rq");
    atomic_write_synced(&root.0, &path, b"first complete body", &mut || true).unwrap();
    assert_eq!(fs::read(&path).unwrap(), b"first complete body");
    assert_eq!(fs::metadata(&path).unwrap().mode() & 0o777, 0o600);
    let old = File::open(&path).unwrap();
    let replacement = vec![b'x'; WRITE_CHUNK_BYTES * 2 + 1];
    atomic_write_synced(&root.0, &path, &replacement, &mut || true).unwrap();
    assert_eq!(fs::read(&path).unwrap(), replacement);
    let mut prior = Vec::new();
    std::io::Read::read_to_end(&mut &old, &mut prior).unwrap();
    assert_eq!(prior, b"first complete body");
    assert!(temporary_files(path.parent().unwrap()).is_empty());
}

#[test]
fn cancellation_during_a_real_write_preserves_the_previous_body_and_allows_retry() {
    let root = Scratch::new();
    let path = root.0.join("maintenance/compaction/segment.microseg");
    atomic_write_synced(&root.0, &path, b"previous durable body", &mut || true).unwrap();
    let replacement = vec![0x41; WRITE_CHUNK_BYTES * 3];
    let mut observed_partial_write = false;
    let error = atomic_write_synced(&root.0, &path, &replacement, &mut || {
        let written = temporary_files(path.parent().unwrap())
            .iter()
            .any(|path| fs::metadata(path).unwrap().len() > 0);
        observed_partial_write |= written;
        !written
    })
    .unwrap_err();
    assert!(observed_partial_write);
    assert_eq!(error.kind(), io::ErrorKind::Interrupted);
    assert_eq!(fs::read(&path).unwrap(), b"previous durable body");
    assert!(temporary_files(path.parent().unwrap()).is_empty());
    atomic_write_synced(&root.0, &path, &replacement, &mut || true).unwrap();
    assert_eq!(fs::read(&path).unwrap(), replacement);
}

#[test]
fn cancellation_before_creation_does_not_create_a_managed_directory() {
    let root = Scratch::new();
    let path = root.0.join("maintenance/raptorq/bundle.rq");
    let error = atomic_write_synced(&root.0, &path, b"body", &mut || false).unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::Interrupted);
    assert!(!root.0.join("maintenance").exists());
}

#[test]
fn destination_links_and_special_files_never_modify_their_targets() {
    let root = Scratch::new();
    let target = root.0.join("canonical-object");
    let path = root.0.join("bundle.rq");
    fs::write(&target, b"canonical bytes").unwrap();
    std::os::unix::fs::symlink(&target, &path).unwrap();
    assert!(atomic_write_synced(&root.0, &path, b"replacement", &mut || true).is_err());
    assert!(path.is_symlink());
    fs::remove_file(&path).unwrap();
    fs::hard_link(&target, &path).unwrap();
    assert!(atomic_write_synced(&root.0, &path, b"replacement", &mut || true).is_err());
    fs::remove_file(&path).unwrap();
    fs::create_dir(&path).unwrap();
    assert!(atomic_write_synced(&root.0, &path, b"replacement", &mut || true).is_err());
    assert!(path.is_dir());
    fs::remove_dir(&path).unwrap();
    #[cfg(target_os = "linux")]
    {
        rustix::fs::mknodat(
            rustix::fs::CWD,
            &path,
            FileType::Fifo,
            Mode::from_raw_mode(0o600),
            0,
        )
        .unwrap();
        assert!(atomic_write_synced(&root.0, &path, b"replacement", &mut || true).is_err());
    }
    assert_eq!(fs::read(&target).unwrap(), b"canonical bytes");
    assert!(temporary_files(&root.0).is_empty());
}

#[test]
fn revalidates_destination_custody_after_staging_and_cleans_failed_writes() {
    let root = Scratch::new();
    let target = root.0.join("canonical-object");
    fs::write(&target, b"canonical bytes").unwrap();
    let path = root.0.join("bundle.rq");
    let mut substituted = false;
    let result = atomic_write_synced(&root.0, &path, b"replacement", &mut || {
        if !substituted && !temporary_files(&root.0).is_empty() {
            std::os::unix::fs::symlink(&target, &path).unwrap();
            substituted = true;
        }
        true
    });
    assert!(substituted);
    assert!(result.is_err());
    assert_eq!(fs::read(&target).unwrap(), b"canonical bytes");
    assert!(path.is_symlink());
    assert!(temporary_files(&root.0).is_empty());
}

#[test]
fn refuses_replacement_of_the_managed_directory_while_staging() {
    let root = Scratch::new();
    let directory = root.0.join("maintenance/raptorq");
    let displaced = root.0.join("displaced-raptorq");
    fs::create_dir_all(&directory).unwrap();
    let path = directory.join("bundle.rq");
    fs::write(&path, b"previous durable body").unwrap();
    let mut substituted = false;
    let error = atomic_write_synced(&root.0, &path, b"new bundle", &mut || {
        if !substituted && !temporary_files(&directory).is_empty() {
            fs::rename(&directory, &displaced).unwrap();
            fs::create_dir(&directory).unwrap();
            substituted = true;
        }
        true
    })
    .unwrap_err();
    assert!(substituted);
    assert!(error.to_string().contains("directory custody changed"));
    assert!(!path.exists());
    assert_eq!(
        fs::read(displaced.join("bundle.rq")).unwrap(),
        b"previous durable body"
    );
    assert!(temporary_files(&displaced).is_empty());
    atomic_write_synced(&root.0, &path, b"retry bundle", &mut || true).unwrap();
    assert_eq!(fs::read(&path).unwrap(), b"retry bundle");
}

#[test]
fn failure_cleanup_never_unlinks_a_replacement_of_the_staging_entry() {
    for replace_with_link in [false, true] {
        let root = Scratch::new();
        let path = root.0.join("bundle.rq");
        let outside = root.0.join("canonical-object");
        fs::write(&path, b"previous bundle").unwrap();
        fs::write(&outside, b"canonical bytes").unwrap();
        let mut substituted = None;
        let error = atomic_write_synced(&root.0, &path, b"new bundle", &mut || {
            if substituted.is_none()
                && let Some(temporary) = temporary_files(&root.0).into_iter().next()
            {
                fs::rename(&temporary, root.0.join("displaced-staging")).unwrap();
                if replace_with_link {
                    std::os::unix::fs::symlink(&outside, &temporary).unwrap();
                } else {
                    fs::write(&temporary, b"other writer's entry").unwrap();
                }
                substituted = Some(temporary);
            }
            true
        })
        .unwrap_err();
        assert!(error.to_string().contains("cleanup lost custody"));
        assert_eq!(fs::read(&path).unwrap(), b"previous bundle");
        assert_eq!(fs::read(&outside).unwrap(), b"canonical bytes");
        let replacement = substituted.expect("staging entry replaced");
        if replace_with_link {
            assert!(replacement.is_symlink());
        } else {
            assert_eq!(fs::read(replacement).unwrap(), b"other writer's entry");
        }
    }
}

#[test]
fn accepts_selected_root_aliases_but_refuses_managed_links_and_path_escapes() {
    let scratch = Scratch::new();
    let root = scratch.0.join("physical");
    let alias = scratch.0.join("selected");
    let outside = scratch.0.join("outside");
    fs::create_dir(&root).unwrap();
    fs::create_dir(&outside).unwrap();
    std::os::unix::fs::symlink(&root, &alias).unwrap();
    let path = alias.join("maintenance/raptorq/bundle.rq");
    atomic_write_synced(&alias, &path, b"owned body", &mut || true).unwrap();
    assert_eq!(
        fs::read(root.join("maintenance/raptorq/bundle.rq")).unwrap(),
        b"owned body"
    );
    std::os::unix::fs::symlink(&outside, alias.join("maintenance/redirect")).unwrap();
    for path in [
        alias.join("maintenance/redirect/escaped.rq"),
        alias.join("../outside/escaped.rq"),
        outside.join("escaped.rq"),
    ] {
        assert!(atomic_write_synced(&alias, &path, b"unowned", &mut || true).is_err());
    }
    assert_eq!(fs::read_dir(&outside).unwrap().count(), 0);
}
