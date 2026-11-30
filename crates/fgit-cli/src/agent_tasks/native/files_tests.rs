use super::*;
use std::os::unix::fs::{MetadataExt, PermissionsExt, symlink};
use std::sync::atomic::{AtomicU64, Ordering};

static NEXT: AtomicU64 = AtomicU64::new(1);
struct Scratch(PathBuf);
impl Scratch {
    fn new() -> Self {
        let root = std::env::temp_dir().join(format!(
            "fg-native-request-files-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir(&root).unwrap();
        fs::set_permissions(&root, fs::Permissions::from_mode(0o700)).unwrap();
        let result = Self(root);
        for directory in [result.task(), result.requests()] {
            fs::create_dir(&directory).unwrap();
            fs::set_permissions(directory, fs::Permissions::from_mode(0o700)).unwrap();
        }
        result
    }
    fn task(&self) -> PathBuf {
        self.0.join("task")
    }
    fn requests(&self) -> PathBuf {
        self.0.join("requests")
    }
    fn output(&self) -> PathBuf {
        self.requests().join("original-request")
    }
    fn private_file(&self, name: &str, bytes: &[u8]) -> PathBuf {
        let path = self.0.join(name);
        fs::write(&path, bytes).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
        path
    }
}
impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

#[test]
fn independent_request_is_private_durable_bounded_and_never_overwritten() {
    let scratch = Scratch::new();
    let destination = Destination::prepare(&scratch.output(), &scratch.task()).unwrap();
    assert!(!scratch.output().exists());
    let original = b"original request bytes and independent pins\0\xff";
    destination.write(original).unwrap();
    let metadata = fs::symlink_metadata(scratch.output()).unwrap();
    assert_eq!(metadata.mode() & 0o077, 0);
    assert_eq!(metadata.nlink(), 1);
    assert_eq!(
        read(&scratch.output(), original.len(), true).unwrap(),
        original
    );
    assert!(read(&scratch.output(), original.len() - 1, true).is_err());
    assert!(destination.write(b"replacement").is_err());
    assert!(Destination::prepare(&scratch.output(), &scratch.task()).is_err());
    assert_eq!(fs::read(scratch.output()).unwrap(), original);
    assert_eq!(fs::read_dir(scratch.task()).unwrap().count(), 0);
}

#[test]
fn input_refuses_symlinks_pipes_directories_and_private_hardlinks_without_blocking() {
    let scratch = Scratch::new();
    let path = scratch.private_file("request", b"original");
    let alias = scratch.0.join("symlink");
    symlink(&path, &alias).unwrap();
    assert!(read(&alias, 128, true).is_err());
    assert!(read(&alias, 128, false).is_err());
    assert!(read(&scratch.task(), 128, false).is_err());
    let fifo = scratch.0.join("pipe");
    rustix::fs::mkfifoat(
        rustix::fs::CWD,
        &fifo,
        rustix::fs::Mode::RUSR | rustix::fs::Mode::WUSR,
    )
    .unwrap();
    assert!(read(&fifo, 128, true).is_err());
    assert!(read(&fifo, 128, false).is_err());
    let linked = scratch.0.join("hardlink");
    fs::hard_link(&path, &linked).unwrap();
    assert!(read(&path, 128, true).is_err());
    assert!(read(&linked, 128, true).is_err());
    assert_eq!(read(&path, 128, false).unwrap(), b"original");
    assert_eq!(fs::read(path).unwrap(), b"original");
}

#[test]
fn request_parent_must_be_private_and_physically_outside_task_even_through_aliases() {
    let scratch = Scratch::new();
    let nested = scratch.task().join("nested");
    fs::create_dir(&nested).unwrap();
    fs::set_permissions(&nested, fs::Permissions::from_mode(0o700)).unwrap();
    for path in [scratch.task().join("request"), nested.join("request")] {
        assert!(Destination::prepare(&path, &scratch.task()).is_err());
    }
    let alias = scratch.0.join("task-alias");
    symlink(scratch.task(), &alias).unwrap();
    assert!(Destination::prepare(&alias.join("request"), &scratch.task()).is_err());
    fs::set_permissions(scratch.requests(), fs::Permissions::from_mode(0o750)).unwrap();
    assert!(Destination::prepare(&scratch.output(), &scratch.task()).is_err());
    fs::set_permissions(scratch.requests(), fs::Permissions::from_mode(0o700)).unwrap();
    Destination::prepare(&scratch.output(), &scratch.task()).unwrap();
    assert!(!scratch.output().exists());
    assert_eq!(fs::read_dir(scratch.requests()).unwrap().count(), 0);
}

#[test]
fn replacing_or_exposing_parent_after_preparation_cannot_publish_request() {
    let scratch = Scratch::new();
    let destination = Destination::prepare(&scratch.output(), &scratch.task()).unwrap();
    fs::set_permissions(scratch.requests(), fs::Permissions::from_mode(0o750)).unwrap();
    assert!(destination.write(b"not published").is_err());
    assert!(!scratch.output().exists());
    fs::set_permissions(scratch.requests(), fs::Permissions::from_mode(0o700)).unwrap();
    let original = scratch.0.join("original-parent");
    fs::rename(scratch.requests(), &original).unwrap();
    fs::create_dir(scratch.requests()).unwrap();
    fs::set_permissions(scratch.requests(), fs::Permissions::from_mode(0o700)).unwrap();
    assert!(destination.write(b"not published").is_err());
    assert!(!scratch.output().exists());
    assert!(!original.join("original-request").exists());
}

#[test]
fn late_output_aliases_and_public_request_permissions_refuse_without_input_mutation() {
    for hardlink in [false, true] {
        let scratch = Scratch::new();
        let original = scratch.private_file("other-input", b"do not overwrite");
        let destination = Destination::prepare(&scratch.output(), &scratch.task()).unwrap();
        if hardlink {
            fs::hard_link(&original, scratch.output()).unwrap();
        } else {
            symlink(&original, scratch.output()).unwrap();
        }
        assert!(destination.write(b"replacement").is_err());
        assert_eq!(fs::read(&original).unwrap(), b"do not overwrite");
        assert_eq!(fs::read(scratch.output()).unwrap(), b"do not overwrite");
    }
    let scratch = Scratch::new();
    let request = scratch.private_file("shared-request", b"original");
    fs::set_permissions(&request, fs::Permissions::from_mode(0o640)).unwrap();
    assert!(read(&request, 128, true).is_err());
    assert_eq!(read(&request, 128, false).unwrap(), b"original");
    assert_eq!(fs::read(request).unwrap(), b"original");
}
