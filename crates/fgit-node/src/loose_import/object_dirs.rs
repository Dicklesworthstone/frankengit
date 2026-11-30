//! Source-owned object directories; these are inputs, never retention roots.
//!
//! The Unix profile pins every selected directory and alternates control file.
//! Other hosts retain the original no-alternates profile until their directory
//! identity/handle contract is implemented, rather than using timestamps as IDs.

#[cfg(unix)]
mod native;
#[cfg(unix)]
pub(super) use native::ObjectDirectories;

#[cfg(unix)]
mod paths;

#[cfg(not(unix))]
use super::{ImportControl, LooseGitImportRefusal, Path, PathBuf};

#[cfg(not(unix))]
#[derive(Debug, Eq, PartialEq)]
pub(super) struct ObjectDirectories {
    directory: PathBuf,
}

#[cfg(not(unix))]
impl ObjectDirectories {
    pub(super) fn resolve(
        directory: &Path,
        control: &ImportControl<'_>,
    ) -> Result<Self, LooseGitImportRefusal> {
        super::source_io::reject_object_alternates_in(directory, control)?;
        Ok(Self {
            directory: directory.to_path_buf(),
        })
    }

    pub(super) fn paths(&self) -> impl Iterator<Item = &Path> {
        std::iter::once(self.directory.as_path())
    }

    pub(super) fn revalidate(
        &self,
        control: &ImportControl<'_>,
    ) -> Result<(), LooseGitImportRefusal> {
        super::source_io::reject_object_alternates_in(&self.directory, control)
    }
}
