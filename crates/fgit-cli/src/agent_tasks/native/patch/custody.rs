//! One create-only node-owned attempt directory per original run.
use super::super::files;
use fgit_agent::RunId;
use std::fs::{self, File, Metadata};
use std::io::Write;
use std::path::{Path, PathBuf};

pub(super) struct Directory {
    parent: File,
    parent_meta: Metadata,
    task: PathBuf,
    directory: File,
    metadata: Metadata,
    path: PathBuf,
}

impl Directory {
    pub fn path(&self) -> &Path {
        &self.path
    }

    pub fn open(task: &Path, run: RunId, create: bool) -> Result<Self, String> {
        Self::open_named(task, &format!("patch-{:032x}", run.value()), create)
    }

    /// A continuation has one create-only slot in its original node-owned attempt.
    /// Moving or copying a task journal cannot mint a second execution slot.
    #[cfg(target_os = "linux")]
    pub fn check_slot(&self, identity: &[u8; 32], create: bool) -> Result<Self, String> {
        self.check()?;
        let result = Self::open_named(
            &self.path,
            &format!("check-{}", super::hex(identity)),
            create,
        )?;
        self.check()?;
        Ok(result)
    }

    fn open_named(task: &Path, name: &str, create: bool) -> Result<Self, String> {
        let named = fs::symlink_metadata(task).map_err(|error| error.to_string())?;
        custody_parent(&named)?;
        let task = task.canonicalize().map_err(|error| error.to_string())?;
        let parent = files::open_directory(&task)?;
        let parent_meta = parent.metadata().map_err(|error| error.to_string())?;
        custody_parent(&parent_meta)?;
        if !files::same_file(&named, &parent_meta) {
            return Err("task directory changed while obtaining patch custody".into());
        }
        if create {
            parent.sync_all().map_err(|error| error.to_string())?;
            Self::mkdir(&parent, name)?;
            parent.sync_all().map_err(|error| {
                format!("attempt directory visibility is unresolved; retain it: {error}")
            })?;
        }
        let directory = Self::open_child(&parent, name)?;
        let metadata = directory.metadata().map_err(|error| error.to_string())?;
        files::private_directory(&metadata)?;
        let result = Self {
            path: task.join(name),
            task,
            parent,
            parent_meta,
            directory,
            metadata,
        };
        result.check()?;
        Ok(result)
    }

    pub fn check(&self) -> Result<(), String> {
        let parent = self.parent.metadata().map_err(|error| error.to_string())?;
        let named_parent = fs::symlink_metadata(&self.task).map_err(|error| error.to_string())?;
        let child = self
            .directory
            .metadata()
            .map_err(|error| error.to_string())?;
        let named_child = fs::symlink_metadata(&self.path).map_err(|error| error.to_string())?;
        for metadata in [&parent, &named_parent] {
            custody_parent(metadata)?;
        }
        for metadata in [&child, &named_child] {
            files::private_directory(metadata)?;
        }
        if !files::same_file(&parent, &self.parent_meta)
            || !files::same_file(&named_parent, &self.parent_meta)
            || !files::same_file(&child, &self.metadata)
            || !files::same_file(&named_child, &self.metadata)
        {
            return Err(
                "task or attempt directory identity changed; retain original custody".into(),
            );
        }
        Ok(())
    }

    pub fn write_new(&self, name: &str, bytes: &[u8]) -> Result<(), String> {
        self.check()?;
        if !matches!(
            name,
            "input.json" | "candidate.fgpatch" | "failure.json" | "grant.json" | "receipt.json"
        ) {
            return Err("unsupported attempt artifact name".into());
        }
        let mut file = self.create_file(name)?;
        file.write_all(bytes)
            .and_then(|()| file.sync_all())
            .and_then(|()| self.directory.sync_all())
            .map_err(|error| {
                format!("attempt artifact persistence is unresolved; retain it: {error}")
            })?;
        let opened = file.metadata().map_err(|error| error.to_string())?;
        let named =
            fs::symlink_metadata(self.path.join(name)).map_err(|error| error.to_string())?;
        files::check_file(&opened, bytes.len(), true)?;
        files::check_file(&named, bytes.len(), true)?;
        if !files::same_file(&opened, &named) || opened.len() != bytes.len() as u64 {
            return Err("attempt artifact identity changed after persistence".into());
        }
        self.check()
    }

    pub fn read(&self, name: &str, maximum: usize) -> Result<Vec<u8>, String> {
        self.check()?;
        if !matches!(
            name,
            "input.json" | "candidate.fgpatch" | "failure.json" | "grant.json" | "receipt.json"
        ) {
            return Err("unsupported attempt artifact name".into());
        }
        let result = files::read(&self.path.join(name), maximum, true)?;
        self.check()?;
        Ok(result)
    }

    pub fn has(&self, name: &str) -> Result<bool, String> {
        self.check()?;
        if !matches!(name, "candidate.fgpatch" | "failure.json") {
            return Err("unsupported attempt artifact name".into());
        }
        match fs::symlink_metadata(self.path.join(name)) {
            Ok(_) => Ok(true),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(false),
            Err(error) => Err(error.to_string()),
        }
    }

    #[cfg(unix)]
    fn mkdir(parent: &File, name: &str) -> Result<(), String> {
        use rustix::fs::Mode;
        rustix::fs::mkdirat(parent, name, Mode::RUSR | Mode::WUSR | Mode::XUSR)
            .map_err(|error| format!(
                "one candidate attempt is permitted per original run; an existing or uncertain directory must be recovered, never reset: {error}"
            ))
    }
    #[cfg(not(unix))]
    fn mkdir(_: &File, _: &str) -> Result<(), String> {
        Err("native task candidate custody requires Unix".into())
    }

    #[cfg(unix)]
    fn open_child(parent: &File, name: &str) -> Result<File, String> {
        use rustix::fs::{Mode, OFlags};
        rustix::fs::openat(
            parent,
            name,
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC | OFlags::NOFOLLOW,
            Mode::empty(),
        )
        .map(File::from)
        .map_err(|error| error.to_string())
    }
    #[cfg(not(unix))]
    fn open_child(_: &File, _: &str) -> Result<File, String> {
        Err("native task candidate custody requires Unix".into())
    }

    #[cfg(unix)]
    fn create_file(&self, name: &str) -> Result<File, String> {
        use rustix::fs::{Mode, OFlags};
        rustix::fs::openat(
            &self.directory,
            name,
            OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::CLOEXEC | OFlags::NOFOLLOW,
            Mode::RUSR | Mode::WUSR,
        )
        .map(File::from)
        .map_err(|error| format!("cannot create attempt artifact: {error}"))
    }
    #[cfg(not(unix))]
    fn create_file(&self, _: &str) -> Result<File, String> {
        Err("native task candidate custody requires Unix".into())
    }
}

fn custody_parent(metadata: &Metadata) -> Result<(), String> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if metadata.is_dir() && metadata.mode() & 0o022 == 0 {
            return Ok(());
        }
    }
    #[cfg(not(unix))]
    let _ = metadata;
    Err("node custody root must be a directory without group/other write permission".into())
}
