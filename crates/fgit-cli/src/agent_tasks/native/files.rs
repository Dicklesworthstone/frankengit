//! Bounded files and independent durable custody for a prepared claim.
use std::fs::{self, File, Metadata};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};

pub(in crate::agent_tasks) fn read(
    path: &Path,
    maximum: usize,
    private: bool,
) -> Result<Vec<u8>, String> {
    let before =
        fs::symlink_metadata(path).map_err(|error| format!("cannot inspect input: {error}"))?;
    check_file(&before, maximum, private)?;
    let mut file = open_read(path)?;
    let opened = file
        .metadata()
        .map_err(|error| format!("cannot inspect opened input: {error}"))?;
    check_file(&opened, maximum, private)?;
    if !same_file(&before, &opened) {
        return Err("input identity changed during open".into());
    }
    let mut bytes = Vec::new();
    (&mut file)
        .take(maximum as u64 + 1)
        .read_to_end(&mut bytes)
        .map_err(|error| format!("cannot read bounded input: {error}"))?;
    let after = file
        .metadata()
        .map_err(|error| format!("cannot recheck input: {error}"))?;
    let named = fs::symlink_metadata(path)
        .map_err(|error| format!("cannot recheck input name: {error}"))?;
    check_file(&after, maximum, private)?;
    check_file(&named, maximum, private)?;
    if bytes.len() > maximum
        || !same_file(&opened, &after)
        || !same_file(&opened, &named)
        || after.len() != bytes.len() as u64
        || opened.len() != after.len()
    {
        return Err("input changed or exceeded its byte limit".into());
    }
    Ok(bytes)
}

pub(super) fn check_file(metadata: &Metadata, maximum: usize, private: bool) -> Result<(), String> {
    if !metadata.is_file() || metadata.len() > maximum as u64 {
        return Err(
            "input must be a bounded regular file, never a symlink, pipe, or device".into(),
        );
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if private && (metadata.mode() & 0o077 != 0 || metadata.nlink() != 1) {
            return Err("claim request must be private and have exactly one hard link".into());
        }
    }
    #[cfg(not(unix))]
    if private {
        return Err("private native claim file custody requires the Unix profile".into());
    }
    Ok(())
}

#[cfg(unix)]
fn open_read(path: &Path) -> Result<File, String> {
    use rustix::fs::{Mode, OFlags};
    rustix::fs::open(
        path,
        OFlags::RDONLY | OFlags::CLOEXEC | OFlags::NOFOLLOW | OFlags::NONBLOCK,
        Mode::empty(),
    )
    .map(File::from)
    .map_err(|error| format!("cannot open bounded input: {error}"))
}

#[cfg(not(unix))]
fn open_read(_path: &Path) -> Result<File, String> {
    Err("native task file custody requires the Unix profile".into())
}

pub(super) fn same_file(a: &Metadata, b: &Metadata) -> bool {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        (a.dev(), a.ino()) == (b.dev(), b.ino())
    }
    #[cfg(not(unix))]
    {
        let _ = (a, b);
        false
    }
}

/// The request file is independent of the task journal. The already-open parent
/// descriptor anchors create and flush; create-new never overwrites prior pins.
pub(in crate::agent_tasks) struct Destination {
    parent: File,
    metadata: Metadata,
    directory: PathBuf,
    name: PathBuf,
    path: PathBuf,
}

impl Destination {
    pub fn path(&self) -> &Path {
        &self.path
    }

    pub fn prepare(path: &Path, task_directory: &Path) -> Result<Self, String> {
        let directory = path
            .parent()
            .ok_or("request file needs an existing private parent")?
            .canonicalize()
            .map_err(|error| format!("cannot resolve request parent: {error}"))?;
        let task = task_directory
            .canonicalize()
            .map_err(|error| format!("cannot resolve task directory: {error}"))?;
        if directory.starts_with(&task) {
            return Err("claim request must be saved outside the task directory".into());
        }
        let name = path.file_name().ok_or("request file must have a name")?;
        let parent = open_directory(&directory)?;
        let metadata = parent
            .metadata()
            .map_err(|error| format!("cannot inspect request parent: {error}"))?;
        private_directory(&metadata)?;
        let path = directory.join(name);
        if path.try_exists().map_err(|error| error.to_string())?
            || fs::symlink_metadata(&path).is_ok()
        {
            return Err("request destination already exists; it will not be overwritten".into());
        }
        let result = Self {
            parent,
            metadata,
            directory,
            name: PathBuf::from(name),
            path,
        };
        result.check()?;
        Ok(result)
    }

    pub fn write(&self, bytes: &[u8]) -> Result<(), String> {
        self.check()?;
        let mut file = self.create()?;
        file.write_all(bytes).and_then(|()| file.sync_all()).and_then(|()| self.parent.sync_all())
            .map_err(|error| format!("prepared request persistence is unresolved; retain this file and its pins: {error}"))?;
        let opened = file.metadata().map_err(|error| error.to_string())?;
        check_file(&opened, bytes.len(), true)?;
        let named = fs::symlink_metadata(&self.path).map_err(|error| error.to_string())?;
        check_file(&named, bytes.len(), true)?;
        if !same_file(&opened, &named) || opened.len() != bytes.len() as u64 {
            return Err(
                "prepared request path changed after write; retain the original request pins"
                    .into(),
            );
        }
        self.check()
    }

    fn check(&self) -> Result<(), String> {
        let named = fs::symlink_metadata(&self.directory).map_err(|error| error.to_string())?;
        let opened = self.parent.metadata().map_err(|error| error.to_string())?;
        private_directory(&named)?;
        private_directory(&opened)?;
        if !same_file(&named, &self.metadata) || !same_file(&opened, &self.metadata) {
            return Err("request parent identity changed".into());
        }
        Ok(())
    }

    #[cfg(unix)]
    fn create(&self) -> Result<File, String> {
        use rustix::fs::{Mode, OFlags};
        rustix::fs::openat(
            &self.parent,
            &self.name,
            OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::CLOEXEC | OFlags::NOFOLLOW,
            Mode::RUSR | Mode::WUSR,
        )
        .map(File::from)
        .map_err(|error| format!("cannot create independent request file: {error}"))
    }

    #[cfg(not(unix))]
    fn create(&self) -> Result<File, String> {
        Err("native task file custody requires the Unix profile".into())
    }
}

#[cfg(unix)]
pub(super) fn open_directory(path: &Path) -> Result<File, String> {
    use rustix::fs::{Mode, OFlags};
    rustix::fs::open(
        path,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC | OFlags::NOFOLLOW,
        Mode::empty(),
    )
    .map(File::from)
    .map_err(|error| format!("cannot open request parent: {error}"))
}

#[cfg(not(unix))]
pub(super) fn open_directory(_path: &Path) -> Result<File, String> {
    Err("native task file custody requires the Unix profile".into())
}

pub(super) fn private_directory(metadata: &Metadata) -> Result<(), String> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if metadata.is_dir() && metadata.mode().trailing_zeros() >= 6 {
            return Ok(());
        }
    }
    #[cfg(not(unix))]
    let _ = metadata;
    Err(
        "request parent must be an existing private directory with no group/other permissions"
            .into(),
    )
}

#[cfg(all(test, unix))]
#[path = "files_tests.rs"]
mod tests;
