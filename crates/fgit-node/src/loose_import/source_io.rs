//! Bounded native source files, refs, and source-kind validation.
use std::io::Read;

use super::refs::SourceRef;
use super::{
    BTreeMap, GitHashAlgorithm, GitOid, ImportControl, InflateLimits, LooseGitImportRefusal,
    MAX_IMPORT_COMPRESSED_OBJECT_BYTES, MAX_IMPORT_COMPRESSED_OBJECT_BYTES_USIZE,
    MAX_IMPORT_DIRECTORY_ENTRIES, MAX_IMPORT_OBJECTS, MAX_IMPORT_PACKED_REFS_HEADER_BYTES,
    MAX_IMPORT_REF_DEPTH, MAX_REF_NAME_LEN, MIN_IMPORT_PACK_INPUT_BYTES, OsStr, PackError,
    PackLimits, PackedObjectSources, ParseLimits, Path, PathBuf, ReadFailure, RefName, control, fs,
    io,
};

#[cfg(not(unix))]
pub(super) fn reject_object_alternates_in(
    object_directory: &Path,
    control: &ImportControl<'_>,
) -> Result<(), LooseGitImportRefusal> {
    control.checkpoint()?;
    let alternates = object_directory.join("info/alternates");
    if path_exists(&alternates, control)? {
        return Err(LooseGitImportRefusal::ObjectAlternatesUnsupported(
            Box::new(alternates),
        ));
    }
    Ok(())
}

/// Packs are streamed into disk custody, so resident memory is one object (or
/// one delta base, program and result) whatever these bounds are. Both the
/// per-pack decoder bound and compressed input therefore follow the selected
/// profile instead of a fixed resident-cache envelope (frankengit-855v).
pub(super) fn import_pack_limits(max_object_bytes: u64, maximum_bytes: u64) -> PackLimits {
    let maximum = usize::try_from(maximum_bytes).unwrap_or(usize::MAX);
    let object = usize::try_from(max_object_bytes).unwrap_or(usize::MAX);
    PackLimits {
        max_input_bytes: usize::try_from(pack_input_limit(maximum_bytes)).unwrap_or(usize::MAX),
        max_object_bytes: object,
        max_total_expanded_bytes: maximum,
        max_cached_bytes: maximum,
        max_delta_work: usize::try_from(delta_work_limit(maximum_bytes)).unwrap_or(usize::MAX),
        ..PackLimits::default().raised_to_object(object)
    }
}

/// Reconstruction work one import may spend, across every pack
/// (frankengit-kxew). A streamed member is reconstructed exactly once:
/// it is charged one unit, and a delta is charged its base length and its
/// result bytes. Both are resolved bytes the profile already bounds, so the
/// work bound follows the same operator decision instead of the fixed
/// 256 MiB default that refused ordinary repositories.
pub(super) const fn delta_work_limit(maximum_bytes: u64) -> u64 {
    maximum_bytes
        .saturating_mul(2)
        .saturating_add(MAX_IMPORT_OBJECTS as u64)
}

/// Compressed pack bytes one import may read, per pack and in total: twice the
/// selected native-byte profile, never less than the 128 MiB floor. A pack
/// whose objects fit the profile exceeds it only through framing and DEFLATE
/// expansion of incompressible members.
pub(super) const fn pack_input_limit(maximum_bytes: u64) -> u64 {
    let doubled = maximum_bytes.saturating_mul(2);
    if doubled > MIN_IMPORT_PACK_INPUT_BYTES {
        doubled
    } else {
        MIN_IMPORT_PACK_INPUT_BYTES
    }
}

pub(super) fn is_ignored_pack_accelerator(path: &Path) -> bool {
    matches!(
        path.extension().and_then(OsStr::to_str),
        Some("bitmap" | "keep" | "mtimes" | "promisor" | "rev")
    )
}

/// Git's pack-directory temporaries: `odb_mkstemp` names them
/// `tmp_<kind>_XXXXXX` while index-pack, pack-objects or a fetch writes, and
/// an interrupted writer leaves them behind. Git's readers never open them
/// (only a renamed `pack-*.pack` with its `.idx` is an object source), `git
/// count-objects -v` reports them as garbage, and `git prune` deletes them.
/// A ref can never name an object that exists only in one, because Git moves
/// a ref only after the pack is renamed into place, so skipping them cannot
/// hide a needed object: a missing object still refuses at closure
/// validation. Only this exact shape qualifies; any other unknown entry
/// remains a typed refusal.
pub(super) fn is_git_temporary_pack_file(file_name: &OsStr) -> bool {
    let Some(rest) = file_name
        .to_str()
        .and_then(|name| name.strip_prefix("tmp_"))
    else {
        return false;
    };
    let Some((kind, suffix)) = rest.split_once('_') else {
        return false;
    };
    matches!(kind, "pack" | "idx" | "rev" | "mtimes" | "bitmap")
        && suffix.len() == 6
        && suffix.bytes().all(|byte| byte.is_ascii_alphanumeric())
}

#[derive(Clone, Copy)]
pub(super) enum BoundedInputClass {
    PackOrIndex,
    RefControl,
    DirectoryControl,
    CompressedLooseObject,
}

impl BoundedInputClass {
    fn limit_refusal(self, path: &Path, limit: u64, observed: u64) -> LooseGitImportRefusal {
        match self {
            Self::PackOrIndex => LooseGitImportRefusal::PackInputBytesExceeded {
                path: Box::new(path.to_path_buf()),
                limit,
                observed,
            },
            Self::RefControl => LooseGitImportRefusal::RefInputBytesExceeded {
                path: Box::new(path.to_path_buf()),
                limit,
                observed,
            },
            Self::DirectoryControl => LooseGitImportRefusal::DirectoryInputBytesExceeded {
                path: Box::new(path.to_path_buf()),
                limit,
                observed,
            },
            Self::CompressedLooseObject => {
                LooseGitImportRefusal::CompressedObjectBytesExceeded { limit, observed }
            }
        }
    }
}

pub(super) fn read_regular_bounded(
    path: &Path,
    operation: &'static str,
    expected: &'static str,
    limit: u64,
    class: BoundedInputClass,
    control: &ImportControl<'_>,
) -> Result<Vec<u8>, LooseGitImportRefusal> {
    let (file, _) = open_regular_bounded(path, operation, expected, limit, class, control)?;
    let bytes = control::read_bytes(file, limit, control).map_err(|error| match error {
        ReadFailure::Io(error) => io_refusal(operation, path.to_path_buf(), error),
        ReadFailure::Interrupted(error) => error,
    })?;
    let observed = u64::try_from(bytes.len()).unwrap_or(u64::MAX);
    if observed > limit {
        return Err(class.limit_refusal(path, limit, observed));
    }
    Ok(bytes)
}

/// The checks of [`read_regular_bounded`] without the read: a regular,
/// non-symlink file within `limit`, returned open with its observed length.
/// A caller that streams it must still bound the bytes it reads, because the
/// file can grow after this check (frankengit-855v).
pub(super) fn open_regular_bounded(
    path: &Path,
    operation: &'static str,
    expected: &'static str,
    limit: u64,
    class: BoundedInputClass,
    control: &ImportControl<'_>,
) -> Result<(fs::File, u64), LooseGitImportRefusal> {
    control.checkpoint()?;
    let metadata = control
        .run(|| fs::symlink_metadata(path))?
        .map_err(|error| io_refusal(operation, path.to_path_buf(), error))?;
    if metadata.file_type().is_symlink() {
        return Err(LooseGitImportRefusal::SymbolicLink(Box::new(
            path.to_path_buf(),
        )));
    }
    if !metadata.is_file() {
        return Err(LooseGitImportRefusal::PathKind {
            expected,
            path: Box::new(path.to_path_buf()),
        });
    }
    if metadata.len() > limit {
        return Err(class.limit_refusal(path, limit, metadata.len()));
    }

    // The path can grow or be replaced after the first metadata check. Open
    // with O_NOFOLLOW | O_NONBLOCK on Unix for every input class (control files,
    // loose objects, packs, indexes, refs) and verify (dev, ino) identity so a
    // swapped symlink or FIFO cannot redirect reads or block waiting for a writer.
    let file = control
        .run(|| crate::bounded_file::open_readonly(path))?
        .map_err(|error| io_refusal(operation, path.to_path_buf(), error))?;
    let opened_metadata = control
        .run(|| file.metadata())?
        .map_err(|error| io_refusal(operation, path.to_path_buf(), error))?;
    if !opened_metadata.is_file() {
        return Err(LooseGitImportRefusal::PathKind {
            expected,
            path: Box::new(path.to_path_buf()),
        });
    }
    if !crate::bounded_file::same_identity(&metadata, &opened_metadata) {
        return Err(LooseGitImportRefusal::SourceLayoutChanged(Box::new(
            path.to_path_buf(),
        )));
    }
    if opened_metadata.len() > limit {
        return Err(class.limit_refusal(path, limit, opened_metadata.len()));
    }
    Ok((file, opened_metadata.len()))
}

#[cfg(test)]
pub(super) fn read_through_first_excess_byte(
    reader: impl Read,
    limit: u64,
) -> Result<Vec<u8>, io::Error> {
    let mut live = || true;
    let control = ImportControl::new(&mut live);
    control::read_bytes(reader, limit, &control).map_err(|error| match error {
        ReadFailure::Io(error) => error,
        ReadFailure::Interrupted(error) => io::Error::other(error.to_string()),
    })
}

pub(super) fn pack_refusal(path: PathBuf, source: PackError) -> LooseGitImportRefusal {
    LooseGitImportRefusal::PackedObject {
        path: Box::new(path),
        source: Box::new(source),
    }
}

pub(super) fn direct_ref_input_limit(object_format: GitHashAlgorithm) -> u64 {
    u64::try_from(
        object_format
            .digest_len()
            .saturating_mul(2)
            .saturating_add(1),
    )
    .unwrap_or(u64::MAX)
}

pub(super) fn head_input_limit() -> u64 {
    u64::try_from(
        b"ref: "
            .len()
            .saturating_add(MAX_REF_NAME_LEN)
            .saturating_add(1),
    )
    .unwrap_or(u64::MAX)
}

pub(super) fn packed_refs_input_limit(object_format: GitHashAlgorithm, max_refs: usize) -> u64 {
    let oid_hex_bytes = object_format.digest_len().saturating_mul(2);
    let direct_line_bytes = oid_hex_bytes
        .saturating_add(1)
        .saturating_add(MAX_REF_NAME_LEN)
        // Packed refs admit both LF and CRLF, so the input envelope must
        // retain the larger line ending even though Git normally writes LF.
        .saturating_add(2);
    let peeled_line_bytes = oid_hex_bytes.saturating_add(3);
    let per_ref_bytes = direct_line_bytes.saturating_add(peeled_line_bytes);
    let total = max_refs
        .saturating_mul(per_ref_bytes)
        .saturating_add(MAX_IMPORT_PACKED_REFS_HEADER_BYTES);
    u64::try_from(total).unwrap_or(u64::MAX)
}

pub(super) fn read_source_refs(
    git_directory: &Path,
    object_format: GitHashAlgorithm,
    max_refs: usize,
    shared_only: bool,
    control: &ImportControl<'_>,
) -> Result<BTreeMap<RefName, SourceRef>, LooseGitImportRefusal> {
    control.checkpoint()?;
    let mut refs = BTreeMap::new();
    for (name, identity) in
        read_packed_refs(git_directory, object_format, max_refs, shared_only, control)?
    {
        control.checkpoint()?;
        refs.insert(name, SourceRef::Direct(identity));
    }
    let loose_root = git_directory.join("refs");
    let Some(metadata) = path_metadata(&loose_root, "inspect loose refs directory", control)?
    else {
        return Ok(refs);
    };
    if metadata.file_type().is_symlink() {
        return Err(LooseGitImportRefusal::SymbolicLink(Box::new(loose_root)));
    }
    if !metadata.is_dir() {
        return Err(LooseGitImportRefusal::PathKind {
            expected: "loose refs directory",
            path: Box::new(loose_root),
        });
    }
    collect_loose_refs(
        &loose_root,
        &loose_root,
        object_format,
        0,
        max_refs,
        &mut refs,
        shared_only,
        control,
    )?;
    if refs.len() > max_refs {
        return Err(LooseGitImportRefusal::RefLimitExceeded {
            observed: refs.len(),
            limit: max_refs,
        });
    }
    Ok(refs)
}

/// Git reserves these namespaces for the selected worktree. Its private
/// packed-refs and any private refs/heads or refs/tags are not shared inputs.
pub(super) const WORKTREE_REF_NAMESPACES: [&str; 3] = ["bisect", "rewritten", "worktree"];

fn is_worktree_ref(name: &RefName) -> bool {
    let bytes = name.as_bytes();
    [
        b"refs/bisect/".as_slice(),
        b"refs/rewritten/",
        b"refs/worktree/",
    ]
    .iter()
    .any(|prefix| bytes.starts_with(prefix))
}

pub(super) fn read_worktree_refs(
    git_directory: &Path,
    object_format: GitHashAlgorithm,
    max_refs: usize,
    refs: &mut BTreeMap<RefName, SourceRef>,
    control: &ImportControl<'_>,
) -> Result<(), LooseGitImportRefusal> {
    let root = git_directory.join("refs");
    let Some(_) = path_metadata(&root, "inspect worktree refs", control)? else {
        return Ok(());
    };
    require_directory(&root, "worktree refs directory", control)?;
    for namespace in WORKTREE_REF_NAMESPACES {
        let directory = root.join(namespace);
        let Some(metadata) = path_metadata(&directory, "inspect worktree ref namespace", control)?
        else {
            continue;
        };
        // The reserved namespace includes its trailing slash. A plain
        // `refs/worktree` ref (or the other two names) is still shared.
        if metadata.is_file() {
            continue;
        }
        require_directory(&directory, "worktree ref namespace", control)?;
        collect_loose_refs(
            &root,
            &directory,
            object_format,
            1,
            max_refs,
            refs,
            false,
            control,
        )?;
    }
    Ok(())
}

pub(super) fn read_source_head(
    git_directory: &Path,
    format: GitHashAlgorithm,
    control: &ImportControl<'_>,
) -> Result<super::layout::SourceHead, LooseGitImportRefusal> {
    control.checkpoint()?;
    let head = git_directory.join("HEAD");
    let metadata = match control.run(|| fs::symlink_metadata(&head))? {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == io::ErrorKind::NotFound => {
            return Err(LooseGitImportRefusal::HeadMissing(Box::new(head)));
        }
        Err(error) => return Err(io_refusal("inspect HEAD", head, error)),
    };
    if metadata.file_type().is_symlink() {
        return Err(LooseGitImportRefusal::SymbolicLink(Box::new(head)));
    }
    if !metadata.is_file() {
        return Err(LooseGitImportRefusal::PathKind {
            expected: "HEAD file",
            path: Box::new(head),
        });
    }

    let bytes = read_regular_bounded(
        &head,
        "read HEAD",
        "HEAD file",
        head_input_limit(),
        BoundedInputClass::RefControl,
        control,
    )?;
    let Some(rest) = bytes.strip_prefix(b"ref: ") else {
        let oid = bytes
            .strip_suffix(b"\n")
            .and_then(|line| std::str::from_utf8(line).ok())
            .and_then(|text| GitOid::from_hex(format, text).ok())
            .filter(|oid| !oid.is_zero())
            .ok_or_else(|| LooseGitImportRefusal::HeadContents(Box::new(head)))?;
        return Ok(super::layout::SourceHead::Detached(oid));
    };
    let Some(target) = rest.strip_suffix(b"\n") else {
        return Err(LooseGitImportRefusal::HeadContents(Box::new(head)));
    };
    if target.is_empty() || target.contains(&b'\n') || target.contains(&b'\r') {
        return Err(LooseGitImportRefusal::HeadContents(Box::new(head)));
    }
    let target = RefName::try_new(target).map_err(|source| LooseGitImportRefusal::RefName {
        path: Box::new(head.clone()),
        source: Box::new(source),
    })?;
    if !target.as_bytes().starts_with(b"refs/heads/") {
        return Err(LooseGitImportRefusal::HeadTargetNotBranch(Box::new(head)));
    }
    Ok(super::layout::SourceHead::Branch(target))
}

pub(super) fn read_packed_refs(
    git_directory: &Path,
    object_format: GitHashAlgorithm,
    max_refs: usize,
    shared_only: bool,
    control: &ImportControl<'_>,
) -> Result<BTreeMap<RefName, GitOid>, LooseGitImportRefusal> {
    control.checkpoint()?;
    let packed = git_directory.join("packed-refs");
    let Some(metadata) = path_metadata(&packed, "inspect packed refs", control)? else {
        return Ok(BTreeMap::new());
    };
    if metadata.file_type().is_symlink() {
        return Err(LooseGitImportRefusal::SymbolicLink(Box::new(packed)));
    }
    if !metadata.is_file() {
        return Err(LooseGitImportRefusal::PathKind {
            expected: "packed refs file",
            path: Box::new(packed),
        });
    }
    let bytes = read_regular_bounded(
        &packed,
        "read packed refs",
        "packed refs file",
        packed_refs_input_limit(object_format, max_refs),
        BoundedInputClass::RefControl,
        control,
    )?;
    let mut refs = BTreeMap::new();
    for raw in bytes.split_inclusive(|byte| *byte == b'\n') {
        control.checkpoint()?;
        let line = raw
            .strip_suffix(b"\r\n")
            .or_else(|| raw.strip_suffix(b"\n"))
            .unwrap_or(raw);
        if line.is_empty() || line.starts_with(b"#") || line.starts_with(b"^") {
            // Only the ref-name field admits arbitrary Git name bytes.
            std::str::from_utf8(line)
                .map_err(|_| LooseGitImportRefusal::PackedRefContents(Box::new(packed.clone())))?;
            continue;
        }
        let Some(separator) = line.iter().position(|byte| *byte == b' ') else {
            return Err(LooseGitImportRefusal::PackedRefContents(Box::new(packed)));
        };
        let identity = std::str::from_utf8(&line[..separator])
            .map_err(|_| LooseGitImportRefusal::PackedRefContents(Box::new(packed.clone())))?;
        let name = &line[separator + 1..];
        if identity.is_empty() || name.is_empty() || name.contains(&b' ') {
            return Err(LooseGitImportRefusal::PackedRefContents(Box::new(
                packed.clone(),
            )));
        }
        let name = RefName::try_new(name).map_err(|error| LooseGitImportRefusal::RefName {
            path: Box::new(packed.clone()),
            source: Box::new(error),
        })?;
        if shared_only && is_worktree_ref(&name) {
            continue;
        }
        let identity = GitOid::from_hex(object_format, identity).map_err(|error| {
            LooseGitImportRefusal::ObjectIdentity {
                path: Box::new(packed.clone()),
                source: Box::new(error),
            }
        })?;
        // A repeated name is a contents-law violation (one ref, one
        // identity), not a size problem: it gets the malformed-contents
        // refusal, and only a genuinely over-limit set names the limit.
        if refs.insert(name, identity).is_some() {
            return Err(LooseGitImportRefusal::PackedRefContents(Box::new(
                packed.clone(),
            )));
        }
        if refs.len() > max_refs {
            return Err(LooseGitImportRefusal::RefLimitExceeded {
                observed: refs.len(),
                limit: max_refs,
            });
        }
    }
    Ok(refs)
}

pub(super) fn collect_loose_refs(
    root: &Path,
    directory: &Path,
    object_format: GitHashAlgorithm,
    depth: usize,
    max_refs: usize,
    refs: &mut BTreeMap<RefName, SourceRef>,
    shared_only: bool,
    control: &ImportControl<'_>,
) -> Result<(), LooseGitImportRefusal> {
    control.checkpoint()?;
    if depth > MAX_IMPORT_REF_DEPTH {
        return Err(LooseGitImportRefusal::RefDepthExceeded {
            limit: MAX_IMPORT_REF_DEPTH,
        });
    }
    for entry in bounded_directory_entries(directory, control)? {
        control.checkpoint()?;
        let path = entry.path();
        let metadata = control
            .run(|| fs::symlink_metadata(&path))?
            .map_err(|error| io_refusal("inspect loose ref", path.clone(), error))?;
        if shared_only
            && depth == 0
            && WORKTREE_REF_NAMESPACES
                .iter()
                .any(|namespace| entry.file_name() == OsStr::new(namespace))
            && !metadata.is_file()
        {
            // The common repository is another worktree for these paths.
            // Never traverse its private state or let it shadow this source.
            continue;
        }
        if metadata.file_type().is_symlink() {
            return Err(LooseGitImportRefusal::SymbolicLink(Box::new(path)));
        }
        if metadata.is_dir() {
            collect_loose_refs(
                root,
                &path,
                object_format,
                depth + 1,
                max_refs,
                refs,
                shared_only,
                control,
            )?;
            continue;
        }
        if !metadata.is_file() {
            return Err(LooseGitImportRefusal::PathKind {
                expected: "loose ref file",
                path: Box::new(path),
            });
        }
        let name = ref_name_from_path(root, &path)?;
        let bytes = read_loose_ref(&path, object_format, control)?;
        refs.insert(name, parse_source_ref(&path, &bytes, object_format)?);
        if refs.len() > max_refs {
            return Err(LooseGitImportRefusal::RefLimitExceeded {
                observed: refs.len(),
                limit: max_refs,
            });
        }
    }
    Ok(())
}

pub(super) fn ref_name_from_path(
    root: &Path,
    path: &Path,
) -> Result<RefName, LooseGitImportRefusal> {
    let relative = path
        .strip_prefix(root)
        .map_err(|_| LooseGitImportRefusal::RefContents(Box::new(path.to_path_buf())))?;
    let mut name = b"refs".to_vec();
    for component in relative.components() {
        let part = component.as_os_str();
        #[cfg(unix)]
        let bytes = std::os::unix::ffi::OsStrExt::as_bytes(part);
        #[cfg(not(unix))]
        let bytes = part
            .to_str()
            .ok_or_else(|| LooseGitImportRefusal::RefContents(Box::new(path.to_path_buf())))?
            .as_bytes();
        name.push(b'/');
        name.extend_from_slice(bytes);
    }
    RefName::try_new(&name).map_err(|error| LooseGitImportRefusal::RefName {
        path: Box::new(path.to_path_buf()),
        source: Box::new(error),
    })
}

/// Inspect the five-byte symbolic prefix before selecting the content bound.
/// Direct refs retain their native-hex envelope; aliases use the existing HEAD
/// name envelope. One opened handle supplies both prefix and bounded remainder.
fn read_loose_ref(
    path: &Path,
    object_format: GitHashAlgorithm,
    control: &ImportControl<'_>,
) -> Result<Vec<u8>, LooseGitImportRefusal> {
    let operation = "read loose ref";
    let maximum = head_input_limit().max(direct_ref_input_limit(object_format));
    let (mut file, observed) = open_regular_bounded(
        path,
        operation,
        "loose ref file",
        maximum,
        BoundedInputClass::RefControl,
        control,
    )?;
    let mut prefix = [0u8; 5];
    let mut length = 0usize;
    while length < prefix.len() {
        let read = control.run(|| file.read(&mut prefix[length..]))?;
        match read {
            Ok(0) => break,
            Ok(count) => length += count,
            Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
            Err(error) => return Err(io_refusal(operation, path.to_path_buf(), error)),
        }
    }
    let limit = if prefix == *b"ref: " {
        head_input_limit()
    } else {
        direct_ref_input_limit(object_format)
    };
    if observed > limit {
        return Err(BoundedInputClass::RefControl.limit_refusal(path, limit, observed));
    }
    let remaining = limit - length as u64;
    let remainder = control::read_bytes(file, remaining, control).map_err(|error| match error {
        ReadFailure::Io(error) => io_refusal(operation, path.to_path_buf(), error),
        ReadFailure::Interrupted(error) => error,
    })?;
    let mut bytes = prefix[..length].to_vec();
    bytes.extend_from_slice(&remainder);
    if bytes.len() as u64 > limit {
        return Err(BoundedInputClass::RefControl.limit_refusal(path, limit, bytes.len() as u64));
    }
    Ok(bytes)
}

pub(super) fn parse_source_ref(
    path: &Path,
    bytes: &[u8],
    object_format: GitHashAlgorithm,
) -> Result<SourceRef, LooseGitImportRefusal> {
    if let Some(symbolic) = bytes.strip_prefix(b"ref: ") {
        let Some(target) = symbolic.strip_suffix(b"\n") else {
            return Err(LooseGitImportRefusal::RefContents(Box::new(
                path.to_path_buf(),
            )));
        };
        if !target.starts_with(b"refs/") {
            return Err(LooseGitImportRefusal::SymbolicRefUnsupported(Box::new(
                path.to_path_buf(),
            )));
        }
        let target = RefName::try_new(target).map_err(|source| LooseGitImportRefusal::RefName {
            path: Box::new(path.to_path_buf()),
            source: Box::new(source),
        })?;
        return Ok(SourceRef::Symbolic {
            target,
            path: path.to_path_buf(),
        });
    }
    let text = std::str::from_utf8(bytes)
        .map_err(|_| LooseGitImportRefusal::RefContents(Box::new(path.to_path_buf())))?;
    let Some(identity) = text.strip_suffix('\n') else {
        return Err(LooseGitImportRefusal::RefContents(Box::new(
            path.to_path_buf(),
        )));
    };
    if identity.is_empty() || identity.contains(['\n', '\r', ' ', '\t']) {
        return Err(LooseGitImportRefusal::RefContents(Box::new(
            path.to_path_buf(),
        )));
    }
    GitOid::from_hex(object_format, identity)
        .map(SourceRef::Direct)
        .map_err(|error| LooseGitImportRefusal::ObjectIdentity {
            path: Box::new(path.to_path_buf()),
            source: Box::new(error),
        })
}

pub(super) fn read_local_object(
    directories: &super::object_dirs::ObjectDirectories,
    identity: GitOid,
    object_format: GitHashAlgorithm,
    max_object_bytes: u64,
    packed: &mut PackedObjectSources,
    control: &ImportControl<'_>,
) -> Result<super::graph::SourceObject, LooseGitImportRefusal> {
    control.checkpoint()?;
    for directory in directories.paths() {
        if let Some(object) = try_read_loose_object(
            directory,
            identity,
            object_format,
            max_object_bytes,
            control,
        )? {
            return Ok(super::graph::SourceObject::Unverified(object));
        }
        if let Some(object) = packed.read_in_directory(directory, identity, control)? {
            return Ok(super::graph::SourceObject::Identified(object));
        }
    }
    Err(LooseGitImportRefusal::ObjectMissing(identity))
}

pub(super) fn try_read_loose_object(
    object_directory: &Path,
    identity: GitOid,
    object_format: GitHashAlgorithm,
    max_object_bytes: u64,
    control: &ImportControl<'_>,
) -> Result<Option<fgit_git_object::LooseObject>, LooseGitImportRefusal> {
    control.checkpoint()?;
    let identity_text = identity.to_string();
    let (directory, file) = identity_text.split_at(2);
    let parent = object_directory.join(directory);
    let path = parent.join(file);
    // An alternate cannot smuggle a loose object through a symlinked shard.
    if path_metadata(&parent, "inspect loose-object directory", control)?.is_some() {
        require_directory(&parent, "loose-object directory", control)?;
    }
    let metadata = match control.run(|| fs::symlink_metadata(&path))? {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(io_refusal("inspect loose object", path, error)),
    };
    if metadata.file_type().is_symlink() {
        return Err(LooseGitImportRefusal::SymbolicLink(Box::new(path)));
    }
    if !metadata.is_file() {
        return Err(LooseGitImportRefusal::PathKind {
            expected: "loose object file",
            path: Box::new(path),
        });
    }
    let compressed = read_regular_bounded(
        &path,
        "read loose object",
        "loose object file",
        MAX_IMPORT_COMPRESSED_OBJECT_BYTES,
        BoundedInputClass::CompressedLooseObject,
        control,
    )?;
    let maximum = usize::try_from(max_object_bytes).unwrap_or(usize::MAX);
    let inflate_limits = InflateLimits {
        max_input_bytes: MAX_IMPORT_COMPRESSED_OBJECT_BYTES_USIZE,
        max_pending_input_bytes: MAX_IMPORT_COMPRESSED_OBJECT_BYTES_USIZE,
        max_output_bytes: maximum,
        ..InflateLimits::GIT_OBJECT
    };
    control::decode_loose(
        &compressed,
        inflate_limits,
        parse_limits(object_format, max_object_bytes),
        control,
    )
    .map(Some)
}

pub(super) fn parse_limits(object_format: GitHashAlgorithm, max_object_bytes: u64) -> ParseLimits {
    ParseLimits {
        max_object_bytes: usize::try_from(max_object_bytes).unwrap_or(usize::MAX),
        tree_reference_bytes: match object_format {
            GitHashAlgorithm::Sha1 => 20,
            GitHashAlgorithm::Sha256 => 32,
        },
        ..ParseLimits::default()
    }
}

pub(super) fn require_directory(
    path: &Path,
    expected: &'static str,
    control: &ImportControl<'_>,
) -> Result<(), LooseGitImportRefusal> {
    control.checkpoint()?;
    let metadata = control
        .run(|| fs::symlink_metadata(path))?
        .map_err(|error| io_refusal("inspect Git source", path.to_path_buf(), error))?;
    if metadata.file_type().is_symlink() {
        return Err(LooseGitImportRefusal::SymbolicLink(Box::new(
            path.to_path_buf(),
        )));
    }
    if metadata.is_dir() {
        Ok(())
    } else {
        Err(LooseGitImportRefusal::PathKind {
            expected,
            path: Box::new(path.to_path_buf()),
        })
    }
}

#[cfg(not(unix))]
fn path_exists(path: &Path, control: &ImportControl<'_>) -> Result<bool, LooseGitImportRefusal> {
    control.checkpoint()?;
    match control.run(|| fs::symlink_metadata(path))? {
        Ok(_) => Ok(true),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(error) => Err(io_refusal("inspect import path", path.to_path_buf(), error)),
    }
}

pub(super) fn path_metadata(
    path: &Path,
    operation: &'static str,
    control: &ImportControl<'_>,
) -> Result<Option<fs::Metadata>, LooseGitImportRefusal> {
    control.checkpoint()?;
    match control.run(|| fs::symlink_metadata(path))? {
        Ok(metadata) => Ok(Some(metadata)),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(io_refusal(operation, path.to_path_buf(), error)),
    }
}

pub(super) fn bounded_directory_entries(
    path: &Path,
    control: &ImportControl<'_>,
) -> Result<Vec<fs::DirEntry>, LooseGitImportRefusal> {
    let mut remaining = MAX_IMPORT_DIRECTORY_ENTRIES;
    bounded_directory_entries_with_budget(path, &mut remaining, control)
}

pub(super) fn bounded_directory_entries_with_budget(
    path: &Path,
    remaining: &mut usize,
    control: &ImportControl<'_>,
) -> Result<Vec<fs::DirEntry>, LooseGitImportRefusal> {
    control.checkpoint()?;
    let entries = control
        .run(|| fs::read_dir(path))?
        .map_err(|error| io_refusal("list import directory", path.to_path_buf(), error))?;
    let mut collected = Vec::new();
    for entry in entries {
        control.checkpoint()?;
        if *remaining == 0 {
            return Err(LooseGitImportRefusal::DirectoryEntryLimitExceeded {
                limit: MAX_IMPORT_DIRECTORY_ENTRIES,
            });
        }
        *remaining -= 1;
        collected.push(entry.map_err(|error| {
            io_refusal("read import directory entry", path.to_path_buf(), error)
        })?);
    }
    control.run(|| collected.sort_by_key(fs::DirEntry::path))?;
    Ok(collected)
}

pub(super) fn io_refusal(
    operation: &'static str,
    path: PathBuf,
    source: io::Error,
) -> LooseGitImportRefusal {
    LooseGitImportRefusal::Io {
        operation,
        path: Box::new(path),
        source: Box::new(source),
    }
}

#[cfg(test)]
mod raw_refs_tests;
