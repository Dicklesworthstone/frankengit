//! Bounded local alternates with live directory and control-file custody.
use std::collections::BTreeMap;
use std::fs::{self, File, Metadata};
use std::io;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};

use rustix::fs::{Mode, OFlags};

use super::super::LooseGitImportRefusal;
use super::super::control::{self, ImportControl, ReadFailure};
use super::super::layout::resolve_directory;
use super::super::source_io::{BoundedInputClass, io_refusal, open_regular_bounded, path_metadata};

const MAX_DIRECTORIES: usize = 64;
const MAX_DEPTH: usize = 8;
const MAX_CONTROL_BYTES: u64 = 16 * 1024;
const MAX_TOTAL_CONTROL_BYTES: u64 = 256 * 1024;

#[derive(Debug)]
struct Pin {
    file: File,
    device: u64,
    inode: u64,
    directory: bool,
}

impl PartialEq for Pin {
    fn eq(&self, other: &Self) -> bool {
        (self.device, self.inode, self.directory) == (other.device, other.inode, other.directory)
    }
}
impl Eq for Pin {}

impl Pin {
    fn directory(path: &Path, control: &ImportControl<'_>) -> Result<Self, LooseGitImportRefusal> {
        let before = control
            .run(|| fs::symlink_metadata(path))?
            .map_err(|error| {
                io_refusal("inspect Git object directory", path.to_path_buf(), error)
            })?;
        if before.file_type().is_symlink() {
            return Err(LooseGitImportRefusal::SymbolicLink(Box::new(
                path.to_path_buf(),
            )));
        }
        if !before.is_dir() {
            return Err(LooseGitImportRefusal::PathKind {
                expected: "Git object directory",
                path: Box::new(path.to_path_buf()),
            });
        }
        let file = control
            .run(|| {
                rustix::fs::open(
                    path,
                    OFlags::RDONLY | OFlags::CLOEXEC | OFlags::DIRECTORY | OFlags::NOFOLLOW,
                    Mode::empty(),
                )
                .map(File::from)
                .map_err(io::Error::from)
            })?
            .map_err(|error| io_refusal("pin Git object directory", path.to_path_buf(), error))?;
        let pin = Self::from_file(file, path, control)?;
        if !pin.matches(&before) {
            return Err(changed(path));
        }
        pin.check(path, control)?;
        Ok(pin)
    }

    fn from_file(
        file: File,
        path: &Path,
        control: &ImportControl<'_>,
    ) -> Result<Self, LooseGitImportRefusal> {
        let metadata = control
            .run(|| file.metadata())?
            .map_err(|error| io_refusal("inspect pinned Git source", path.to_path_buf(), error))?;
        Ok(Self {
            file,
            device: metadata.dev(),
            inode: metadata.ino(),
            directory: metadata.is_dir(),
        })
    }

    fn matches(&self, metadata: &Metadata) -> bool {
        !metadata.file_type().is_symlink()
            && (metadata.is_dir() || metadata.is_file())
            && self.directory == metadata.is_dir()
            && self.device == metadata.dev()
            && self.inode == metadata.ino()
    }

    fn check(&self, path: &Path, control: &ImportControl<'_>) -> Result<(), LooseGitImportRefusal> {
        let named = control
            .run(|| fs::symlink_metadata(path))?
            .map_err(|error| io_refusal("recheck pinned Git source", path.to_path_buf(), error))?;
        if !self.matches(&named) {
            return Err(changed(path));
        }
        Ok(())
    }
}

#[derive(Debug, Eq, PartialEq)]
struct Control {
    pin: Pin,
    bytes: Vec<u8>,
}

#[derive(Debug, Eq, PartialEq)]
struct Directory {
    path: PathBuf,
    pin: Pin,
    info: Option<Pin>,
    alternates: Option<Control>,
}

impl Directory {
    fn read(
        path: PathBuf,
        pin: Pin,
        bytes_left: &mut u64,
        control: &ImportControl<'_>,
    ) -> Result<Self, LooseGitImportRefusal> {
        let info_path = path.join("info");
        let info =
            if path_metadata(&info_path, "inspect Git object information", control)?.is_some() {
                Some(Pin::directory(&info_path, control)?)
            } else {
                None
            };
        let alternates_path = info_path.join("alternates");
        let alternates = if info.is_some()
            && path_metadata(&alternates_path, "inspect Git object alternates", control)?.is_some()
        {
            Some(read_control(&alternates_path, bytes_left, control)?)
        } else {
            None
        };
        pin.check(&path, control)?;
        if let Some(info) = &info {
            info.check(&info_path, control)?;
        }
        Ok(Self {
            path,
            pin,
            info,
            alternates,
        })
    }
}

/// An ordered, descriptor-pinned source inventory. Ref names always come from
/// the selected repository, never from an alternate's surrounding repository.
#[derive(Debug, Eq, PartialEq)]
pub(in crate::loose_import) struct ObjectDirectories {
    directories: Vec<Directory>,
}

impl ObjectDirectories {
    pub(in crate::loose_import) fn resolve(
        directory: &Path,
        control: &ImportControl<'_>,
    ) -> Result<Self, LooseGitImportRefusal> {
        let mut result = Self {
            directories: Vec::new(),
        };
        let mut seen = BTreeMap::new();
        let mut bytes_left = MAX_TOTAL_CONTROL_BYTES;
        result.visit(
            directory.to_path_buf(),
            0,
            &mut seen,
            &mut bytes_left,
            control,
        )?;
        Ok(result)
    }

    fn visit(
        &mut self,
        path: PathBuf,
        depth: usize,
        seen: &mut BTreeMap<PathBuf, usize>,
        bytes_left: &mut u64,
        control: &ImportControl<'_>,
    ) -> Result<(), LooseGitImportRefusal> {
        control.checkpoint()?;
        let pin = Pin::directory(&path, control)?;
        if let Some(index) = seen.get(&path) {
            if self.directories[*index].pin != pin {
                return Err(changed(&path));
            }
            return Ok(());
        }
        if depth > MAX_DEPTH {
            return Err(limit(&path, "alternate depth", MAX_DEPTH));
        }
        if self.directories.len() == MAX_DIRECTORIES {
            return Err(limit(&path, "object directories", MAX_DIRECTORIES));
        }
        let directory = Directory::read(path.clone(), pin, bytes_left, control)?;
        let targets = match &directory.alternates {
            Some(alternates) => {
                super::paths::parse(&alternates.bytes, &path.join("info/alternates"), control)?
            }
            None => Vec::new(),
        };
        seen.insert(path.clone(), self.directories.len());
        self.directories.push(directory);
        for target in targets {
            // The base is the object directory, not its info/ subdirectory.
            // Resolution checks every selected component before reducing '..'.
            let resolved = resolve_directory(&path, &target, control)?;
            self.visit(resolved, depth + 1, seen, bytes_left, control)?;
        }
        Ok(())
    }

    pub(in crate::loose_import) fn paths(&self) -> impl Iterator<Item = &Path> {
        self.directories
            .iter()
            .map(|directory| directory.path.as_path())
    }

    /// Recheck only the original inventory. A new control path is refused
    /// before following it; unchanged bytes cannot conceal inode substitution.
    pub(in crate::loose_import) fn revalidate(
        &self,
        control: &ImportControl<'_>,
    ) -> Result<(), LooseGitImportRefusal> {
        let mut bytes_left = MAX_TOTAL_CONTROL_BYTES;
        for expected in &self.directories {
            expected.pin.check(&expected.path, control)?;
            let observed = Directory::read(
                expected.path.clone(),
                Pin::directory(&expected.path, control)?,
                &mut bytes_left,
                control,
            )?;
            if observed != *expected {
                return Err(changed(&expected.path));
            }
        }
        control.checkpoint()
    }
}

fn read_control(
    path: &Path,
    bytes_left: &mut u64,
    control: &ImportControl<'_>,
) -> Result<Control, LooseGitImportRefusal> {
    let maximum = MAX_CONTROL_BYTES.min(*bytes_left);
    let (file, _) = open_regular_bounded(
        path,
        "read Git object alternates",
        "regular object-alternates file",
        maximum,
        BoundedInputClass::DirectoryControl,
        control,
    )
    .map_err(|error| match error {
        LooseGitImportRefusal::DirectoryInputBytesExceeded { observed, .. } => {
            control_bytes_exceeded(path, *bytes_left, observed)
        }
        error => error,
    })?;
    let pin = Pin::from_file(file, path, control)?;
    let bytes =
        control::read_bytes(&pin.file, maximum, control).map_err(|failure| match failure {
            ReadFailure::Io(error) => {
                io_refusal("read Git object alternates", path.to_path_buf(), error)
            }
            ReadFailure::Interrupted(error) => error,
        })?;
    let observed = u64::try_from(bytes.len()).unwrap_or(u64::MAX);
    if observed > maximum {
        return Err(control_bytes_exceeded(path, *bytes_left, observed));
    }
    *bytes_left -= observed;
    pin.check(path, control)?;
    Ok(Control { pin, bytes })
}

fn control_bytes_exceeded(path: &Path, remaining: u64, observed: u64) -> LooseGitImportRefusal {
    let (limit, observed) = if remaining < MAX_CONTROL_BYTES {
        (
            MAX_TOTAL_CONTROL_BYTES,
            MAX_TOTAL_CONTROL_BYTES
                .saturating_sub(remaining)
                .saturating_add(observed),
        )
    } else {
        (MAX_CONTROL_BYTES, observed)
    };
    LooseGitImportRefusal::DirectoryInputBytesExceeded {
        path: Box::new(path.to_path_buf()),
        limit,
        observed,
    }
}

fn changed(path: &Path) -> LooseGitImportRefusal {
    LooseGitImportRefusal::SourceLayoutChanged(Box::new(path.to_path_buf()))
}

fn limit(path: &Path, resource: &'static str, limit: usize) -> LooseGitImportRefusal {
    LooseGitImportRefusal::ObjectAlternatesLimitExceeded {
        path: Box::new(path.to_path_buf()),
        resource,
        limit,
    }
}

#[cfg(test)]
mod tests;
