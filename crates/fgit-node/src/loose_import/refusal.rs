//! Typed source-import refusals, shared by loose and packed validation.
use super::{
    Display, Error, Formatter, GitOid, LooseObjectDecodeError, NodeRefusal, ObjectError, PackError,
    PathBuf, RefName, TypeRefusal, fmt, io,
};

/// Refusal while reading a bounded ordinary local Git directory.
#[derive(Debug)]
pub enum LooseGitImportRefusal {
    /// An explicit mapped local fetch failed before canonical admission.
    Fetch {
        /// Stable bounded profile reason.
        reason: &'static str,
        /// Semantic, interruption or resource classification.
        code: fgit_types::RefusalCode,
    },
    /// Preparation stopped under its caller-owned control. This is not proof
    /// of rollback or a canonical terminal decision. A runtime exhaustion keeps
    /// its exact dimension; no replacement budget is minted to continue.
    Interrupted {
        code: fgit_types::RefusalCode,
        exhaustion: Option<fgit_runtime::Exhaustion>,
    },
    /// Canonical metadata cannot fit both the store and its readers. Detected
    /// after graph validation but before durable object placement/publication.
    PublicationMetadataTooLarge {
        body: &'static str,
        observed: u64,
        limit: u64,
    },
    /// The canonical metadata encoder refused a verified source description.
    PublicationMetadataInvalid {
        body: &'static str,
        source: Box<fgit_codec::CodecRefusal>,
    },
    /// The source path or one required child could not be inspected or read.
    Io {
        /// Operation that refused.
        operation: &'static str,
        /// Path passed to the operating system.
        path: Box<PathBuf>,
        /// Operating-system failure.
        source: Box<io::Error>,
    },
    /// The source or one of its entries was a symlink, which this local import
    /// profile deliberately does not follow.
    SymbolicLink(Box<PathBuf>),
    /// The selected Git administrative layout has no local objects directory.
    GitDirectoryMissing(Box<PathBuf>),
    /// A gitfile or commondir does not name one supported source layout.
    DirectoryControlInvalid {
        path: Box<PathBuf>,
        reason: &'static str,
    },
    /// Directory indirection exceeded its independent pre-read byte budget.
    DirectoryInputBytesExceeded {
        path: Box<PathBuf>,
        limit: u64,
        observed: u64,
    },
    /// The gitfile, common directory or selected refs changed during source
    /// verification. No object from this import has left quarantine.
    SourceLayoutChanged(Box<PathBuf>),
    /// A required path had the wrong filesystem kind.
    PathKind {
        /// Expected kind.
        expected: &'static str,
        /// Observed path.
        path: Box<PathBuf>,
    },
    /// One `.pack` or `.idx` file lacked its same-stem companion.
    PackPairMissing(Box<PathBuf>),
    /// A pack-directory entry was neither a pack pair nor a recognized derived
    /// accelerator that this import profile can safely ignore.
    PackDirectoryEntryUnsupported(Box<PathBuf>),
    /// The source exceeded the bounded number of local pack pairs before any
    /// pack body was opened.
    PackFileLimitExceeded { limit: usize },
    /// One pack/index file or the selected aggregate exceeded its pre-read
    /// byte envelope.
    PackInputBytesExceeded {
        /// File or pack directory whose envelope was exceeded.
        path: Box<PathBuf>,
        /// Selected byte ceiling.
        limit: u64,
        /// Observed or attempted bytes.
        observed: u64,
    },
    /// `HEAD`, one loose ref, or `packed-refs` exceeded its derived byte
    /// envelope before the importer parsed or retained the complete file.
    RefInputBytesExceeded {
        /// Exact ref-control file whose envelope was exceeded.
        path: Box<PathBuf>,
        /// Derived byte ceiling for this file and import profile.
        limit: u64,
        /// Observed bytes, or the first byte beyond `limit` for a growing file.
        observed: u64,
    },
    /// A selected idx/pack pair failed structural, checksum, association,
    /// delta, resource, or native-object verification.
    PackedObject {
        /// Exact pack or index file at the failing boundary.
        path: Box<PathBuf>,
        /// Stable first-party pack refusal.
        source: Box<PackError>,
    },
    /// The host does not implement the pinned local-alternates profile.
    ObjectAlternatesUnsupported(Box<PathBuf>),
    /// A local alternates control contains an unsupported or malformed path.
    ObjectAlternatesInvalid {
        path: Box<PathBuf>,
        reason: &'static str,
    },
    /// The whole local object-directory graph exceeded one discovery bound.
    ObjectAlternatesLimitExceeded {
        path: Box<PathBuf>,
        resource: &'static str,
        limit: usize,
    },
    /// A ref path was not representable in the canonical ref vocabulary.
    RefName {
        /// Source path for the invalid name.
        path: Box<PathBuf>,
        /// Canonical-name refusal.
        source: Box<TypeRefusal>,
    },
    /// A direct ref, packed-ref line, or object filename did not use canonical
    /// lowercase native object hex.
    ObjectIdentity {
        /// Source path containing the identity text.
        path: Box<PathBuf>,
        /// Native-identity refusal.
        source: Box<TypeRefusal>,
    },
    /// A symbolic source ref targets something outside the selected `refs/`
    /// namespace, such as a pseudoref. It cannot add another source.
    SymbolicRefUnsupported(Box<PathBuf>),
    /// A symbolic ref names a ref absent from the selected source namespace.
    SymbolicRefTargetMissing { path: Box<PathBuf>, target: RefName },
    /// A selected symbolic-ref chain revisits one of its own refs.
    SymbolicRefCycle(Box<PathBuf>),
    /// A symbolic-ref chain exceeds the independent alias-hop envelope.
    SymbolicRefDepthExceeded { path: Box<PathBuf>, limit: usize },
    /// The source repository did not carry the required `HEAD` symbolic-ref
    /// file. Import must not manufacture a default branch target.
    HeadMissing(Box<PathBuf>),
    /// The source `HEAD` was direct rather than symbolic.
    HeadNotSymbolic(Box<PathBuf>),
    /// The source `HEAD` symbolic-ref line was ambiguous or malformed.
    HeadContents(Box<PathBuf>),
    /// The source `HEAD` symbolic ref named a namespace other than
    /// `refs/heads/*`.
    HeadTargetNotBranch(Box<PathBuf>),
    /// A direct ref file did not contain exactly one native object identity.
    RefContents(Box<PathBuf>),
    /// A packed-refs file did not contain its closed direct-ref grammar.
    PackedRefContents(Box<PathBuf>),
    /// The source named an object unavailable from every declared loose or
    /// checksum-bound packed source.
    ObjectMissing(GitOid),
    /// A reconstructed object body did not reproduce the object identity that
    /// selected it.
    ObjectIdentityMismatch {
        /// Identity requested by a ref or parent object.
        expected: GitOid,
        /// Identity reproduced from the verified loose body.
        observed: GitOid,
    },
    /// A native graph edge is ambiguous, has the wrong kind, or exceeds its
    /// bounded validation work. This is a pre-staging failure, not a decision.
    ObjectGraph {
        identity: GitOid,
        code: fgit_types::RefusalCode,
    },
    /// Bounded zlib/loose decoding refused the source object.
    LooseObject(Box<LooseObjectDecodeError>),
    /// A parsed object could not yield a complete closure edge set.
    ObjectStructure(Box<ObjectError>),
    /// A commit reachable from a source ref lacked its required tree edge.
    CommitTreeMissing(GitOid),
    /// An annotated tag reachable from a source ref lacked exactly one object
    /// edge.
    TagObjectMissing(GitOid),
    /// The caller requested a staging ref bound above this implementation's
    /// hard profile. No source ref count has been observed.
    RefLimitInvalid { requested: usize, maximum: usize },
    /// The source exceeded the explicit direct-ref bound before more state was
    /// allocated.
    RefLimitExceeded {
        /// Unique refs observed when traversal first exceeded the bound.
        observed: usize,
        limit: usize,
    },
    /// The source exceeded the explicit reachable-object bound before another
    /// object was opened.
    ObjectLimitExceeded { limit: usize },
    /// The next validated object would exceed the aggregate import byte bound.
    TotalObjectBytesExceeded { limit: u64, observed: u64 },
    /// A reachable compressed loose file exceeded the pre-read bound.
    CompressedObjectBytesExceeded { limit: u64, observed: u64 },
    /// One ref directory was nested beyond the explicit traversal limit.
    RefDepthExceeded { limit: usize },
    /// One directory listed more entries than the bounded profile permits.
    DirectoryEntryLimitExceeded { limit: usize },
    /// Verified object placement refused before the import could become a
    /// candidate publication.
    Node(Box<NodeRefusal>),
}

impl LooseGitImportRefusal {
    /// The import's expanded-byte limit and the bytes observed past it, for a
    /// refusal that a larger `--max-expanded-mib` profile could admit. Both
    /// the graph walk and a packed source's expansion enforce that limit; a
    /// real repository is packed, so it usually stops in the pack.
    #[must_use]
    pub fn expanded_bytes_exceeded(&self) -> Option<(u64, u64)> {
        match self {
            Self::TotalObjectBytesExceeded { limit, observed } => Some((*limit, *observed)),
            Self::PackedObject { source, .. } => match source.as_ref() {
                PackError::TotalExpandedLimit { actual, limit } => Some((
                    u64::try_from(*limit).unwrap_or(u64::MAX),
                    u64::try_from(*actual).unwrap_or(u64::MAX),
                )),
                _ => None,
            },
            _ => None,
        }
    }
}

impl Display for LooseGitImportRefusal {
    fn fmt(&self, formatter: &mut Formatter<'_>) -> fmt::Result {
        match self {
            Self::Fetch { reason, code } => {
                write!(formatter, "mapped local fetch refused ({code:?}): {reason}")
            }
            Self::Interrupted { code, exhaustion } => write!(
                formatter,
                "source import interrupted: {code:?}; exhaustion={exhaustion:?}"
            ),
            Self::PublicationMetadataTooLarge {
                body,
                observed,
                limit,
            } => write!(
                formatter,
                "source import publication metadata {body} needs {observed} bytes; limit is {limit}; refused before object placement; increasing the timeout or expanded-byte limit cannot change this metadata bound"
            ),
            Self::PublicationMetadataInvalid { body, source } => write!(
                formatter,
                "source import publication metadata {body} is invalid before object placement: {source}"
            ),
            Self::Io {
                operation,
                path,
                source,
            } => write!(formatter, "cannot {operation} {}: {source}", path.display()),
            Self::SymbolicLink(path) => {
                write!(
                    formatter,
     …6069 tokens truncated…     // `refs/worktree` ref (or the other two names) is still shared.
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

pub(super) fn read_head_target(
    git_directory: &Path,
    control: &ImportControl<'_>,
) -> Result<RefName, LooseGitImportRefusal> {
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
        return Err(LooseGitImportRefusal::HeadNotSymbolic(Box::new(head)));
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
    Ok(target)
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
            return Err(LooseGitImportRefusal::PackedRefContents(Box::new(
                packed.clone(),
            )));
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
            Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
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
