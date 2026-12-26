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
    /// The source repository did not carry the required `HEAD`
    /// file. Import must not manufacture a default branch target.
    HeadMissing(Box<PathBuf>),
    /// Initial import requires a symbolic branch HEAD.
    HeadNotSymbolic(Box<PathBuf>),
    /// The source `HEAD` line contained a malformed branch target or object ID.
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
    /// Source Git repository contained no branches or direct refs to import.
    NoSourceRefs(Box<PathBuf>),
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
                    "loose import refuses symbolic link {}",
                    path.display()
                )
            }
            Self::GitDirectoryMissing(path) => write!(
                formatter,
                "source {} is neither a bare Git directory nor a worktree with .git; pass the path to a Git repository directory or its .git directory",
                path.display()
            ),
            Self::DirectoryControlInvalid { path, reason } => write!(
                formatter,
                "local Git directory control {} is invalid: {reason}",
                path.display()
            ),
            Self::DirectoryInputBytesExceeded {
                path,
                limit,
                observed,
            } => write!(
                formatter,
                "local Git directory control {} is {observed} bytes, exceeding {limit}",
                path.display()
            ),
            Self::SourceLayoutChanged(path) => write!(
                formatter,
                "local Git source layout or selected refs changed at {}; retry with a stable source",
                path.display()
            ),
            Self::PathKind { expected, path } => {
                write!(formatter, "expected {expected} at {}", path.display())
            }
            Self::PackPairMissing(path) => write!(
                formatter,
                "local Git import requires a same-stem .pack/.idx pair for {}",
                path.display()
            ),
            Self::PackDirectoryEntryUnsupported(path) => write!(
                formatter,
                "local Git import does not recognize pack-directory entry {}",
                path.display()
            ),
            Self::PackFileLimitExceeded { limit } => {
                write!(formatter, "local Git import pack count exceeds {limit}")
            }
            Self::PackInputBytesExceeded {
                path,
                limit,
                observed,
            } => write!(
                formatter,
                "local Git import input {} is {observed} bytes, exceeding {limit}",
                path.display()
            ),
            Self::RefInputBytesExceeded {
                path,
                limit,
                observed,
            } => write!(
                formatter,
                "local Git ref input {} is {observed} bytes, exceeding {limit}",
                path.display()
            ),
            Self::PackedObject { path, source } => match source.as_ref() {
                // The import's expanded-byte profile, reached while expanding
                // a pack's members (reachable or not).
                PackError::TotalExpandedLimit { actual, limit } => write!(
                    formatter,
                    "packed object bytes {actual} exceed import limit {limit} in local Git packed object source {}",
                    path.display()
                ),
                _ => write!(
                    formatter,
                    "local Git packed object source {} refused: {source}",
                    path.display()
                ),
            },
            Self::ObjectAlternatesUnsupported(path) => write!(
                formatter,
                "local Git object alternates at {} are unsupported on this host",
                path.display()
            ),
            Self::ObjectAlternatesInvalid { path, reason } => write!(
                formatter,
                "invalid local Git object alternates at {}: {reason}",
                path.display()
            ),
            Self::ObjectAlternatesLimitExceeded {
                path,
                resource,
                limit,
            } => write!(
                formatter,
                "local Git object alternates at {} exceed {resource} limit {limit}",
                path.display()
            ),
            Self::RefName { path, source } => {
                write!(formatter, "invalid source ref {}: {source}", path.display())
            }
            Self::ObjectIdentity { path, source } => match source.as_ref() {
                TypeRefusal::LengthOutOfRange {
                    field: "GitOidSha256",
                    observed: 40,
                    ..
                } => write!(
                    formatter,
                    "object format mismatch at {}: source repository uses SHA-1 (40-character object IDs), but this FrankenGit store uses SHA-256 (64-character object IDs); run 'fg init <storage> <tenant> <repo> sha1' to create a SHA-1 store, or import from a SHA-256 Git repository",
                    path.display()
                ),
                TypeRefusal::LengthOutOfRange {
                    field: "GitOidSha1",
                    observed: 64,
                    ..
                } => write!(
                    formatter,
                    "object format mismatch at {}: source repository uses SHA-256 (64-character object IDs), but this FrankenGit store uses SHA-1 (40-character object IDs); run 'fg init <storage> <tenant> <repo> sha256' to create a SHA-256 store, or import from a SHA-1 Git repository",
                    path.display()
                ),
                _ => write!(
                    formatter,
                    "invalid native object ID at {}: expected a 40-character (SHA-1) or 64-character (SHA-256) lowercase hexadecimal object ID; verify the source repository is not corrupted",
                    path.display()
                ),
            },
            Self::SymbolicRefUnsupported(path) => {
                write!(
                    formatter,
                    "source symbolic ref {} targets outside the selected refs namespace",
                    path.display()
                )
            }
            Self::SymbolicRefTargetMissing { path, target } => write!(
                formatter,
                "source symbolic ref {} targets missing ref {target}",
                path.display()
            ),
            Self::SymbolicRefCycle(path) => write!(
                formatter,
                "source symbolic ref {} belongs to a cycle",
                path.display()
            ),
            Self::SymbolicRefDepthExceeded { path, limit } => write!(
                formatter,
                "source symbolic ref {} exceeds the {limit}-hop alias limit",
                path.display()
            ),
            Self::HeadMissing(path) => write!(
                formatter,
                "loose import requires HEAD at {}",
                path.display()
            ),
            Self::HeadNotSymbolic(path) => write!(
                formatter,
                "loose import requires HEAD at {} to be symbolic",
                path.display()
            ),
            Self::HeadContents(path) => write!(
                formatter,
                "source HEAD {} must contain one branch target or a direct nonzero native object ID",
                path.display()
            ),
            Self::HeadTargetNotBranch(path) => write!(
                formatter,
                "source HEAD {} targets a non-branch ref",
                path.display()
            ),
            Self::RefContents(path) => {
                write!(
                    formatter,
                    "source ref {} does not contain one native object id",
                    path.display()
                )
            }
            Self::PackedRefContents(path) => {
                write!(
                    formatter,
                    "packed refs file {} is malformed",
                    path.display()
                )
            }
            Self::ObjectMissing(identity) => {
                write!(formatter, "source is missing reachable object {identity}")
            }
            Self::ObjectIdentityMismatch { expected, observed } => write!(
                formatter,
                "source object named {expected} re-identifies as {observed}"
            ),
            // The objects read so far are sound; there are too many of these.
            Self::ObjectGraph {
                identity,
                code: fgit_types::RefusalCode::ResourceBudgetExceeded,
            } => write!(
                formatter,
                "the source repository has more than {} links between its objects (tree entries, parents and tag targets), the most that one import follows; reading stopped at object {identity}",
                fgit_git_object::MAX_GRAPH_EDGES
            ),
            Self::ObjectGraph { identity, code } => write!(
                formatter,
                "source object {identity} has an invalid native graph: {code:?}"
            ),
            Self::LooseObject(source) => Display::fmt(source, formatter),
            Self::ObjectStructure(source) => Display::fmt(source, formatter),
            Self::CommitTreeMissing(identity) => {
                write!(formatter, "reachable commit {identity} has no tree edge")
            }
            Self::TagObjectMissing(identity) => {
                write!(
                    formatter,
                    "reachable annotated tag {identity} has no unique object edge"
                )
            }
            Self::RefLimitInvalid { requested, maximum } => write!(
                formatter,
                "requested source import ref limit {requested} exceeds supported staging maximum {maximum}; select a limit no greater than {maximum}; this invocation stopped before reading source refs"
            ),
            Self::RefLimitExceeded { observed, limit } => write!(
                formatter,
                "source import observed {observed} refs; limit is {limit}; reduce the source ref set or transfer refs in bounded receive requests; this invocation stopped before admission"
            ),
            Self::ObjectLimitExceeded { limit } => {
                write!(formatter, "reachable object count exceeds {limit}")
            }
            Self::TotalObjectBytesExceeded { limit, observed } => write!(
                formatter,
                "reachable object bytes {observed} exceed import limit {limit}"
            ),
            Self::CompressedObjectBytesExceeded { limit, observed } => write!(
                formatter,
                "compressed loose object bytes {observed} exceed import limit {limit}"
            ),
            Self::RefDepthExceeded { limit } => {
                write!(formatter, "source ref nesting exceeds {limit}")
            }
            Self::DirectoryEntryLimitExceeded { limit } => {
                write!(formatter, "source directory entry count exceeds {limit}")
            }
            Self::NoSourceRefs(path) => write!(
                formatter,
                "source Git repository at {} is empty (no branches or refs to import); create at least one commit and branch in the source repository before running 'fg import'",
                path.display()
            ),
            Self::Node(source) => Display::fmt(source, formatter),
        }
    }
}

impl Error for LooseGitImportRefusal {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::PublicationMetadataInvalid { source, .. } => Some(source.as_ref()),
            Self::Io { source, .. } => Some(source.as_ref()),
            Self::RefName { source, .. } | Self::ObjectIdentity { source, .. } => {
                Some(source.as_ref())
            }
            Self::LooseObject(source) => Some(source.as_ref()),
            Self::ObjectStructure(source) => Some(source.as_ref()),
            Self::PackedObject { source, .. } => Some(source.as_ref()),
            Self::Node(source) => Some(source.as_ref()),
            Self::Fetch { .. }
            | Self::PublicationMetadataTooLarge { .. }
            | Self::Interrupted { .. }
            | Self::SymbolicLink(_)
            | Self::GitDirectoryMissing(_)
            | Self::DirectoryControlInvalid { .. }
            | Self::DirectoryInputBytesExceeded { .. }
            | Self::SourceLayoutChanged(_)
            | Self::PathKind { .. }
            | Self::PackPairMissing(_)
            | Self::PackDirectoryEntryUnsupported(_)
            | Self::PackFileLimitExceeded { .. }
            | Self::PackInputBytesExceeded { .. }
            | Self::RefInputBytesExceeded { .. }
            | Self::ObjectAlternatesInvalid { .. }
            | Self::ObjectAlternatesLimitExceeded { .. }
            | Self::ObjectAlternatesUnsupported(_)
            | Self::SymbolicRefUnsupported(_)
            | Self::SymbolicRefTargetMissing { .. }
            | Self::SymbolicRefCycle(_)
            | Self::SymbolicRefDepthExceeded { .. }
            | Self::HeadMissing(_)
            | Self::HeadNotSymbolic(_)
            | Self::HeadContents(_)
            | Self::HeadTargetNotBranch(_)
            | Self::RefContents(_)
            | Self::PackedRefContents(_)
            | Self::ObjectMissing(_)
            | Self::ObjectIdentityMismatch { .. }
            | Self::ObjectGraph { .. }
            | Self::CommitTreeMissing(_)
            | Self::TagObjectMissing(_)
            | Self::RefLimitInvalid { .. }
            | Self::RefLimitExceeded { .. }
            | Self::ObjectLimitExceeded { .. }
            | Self::TotalObjectBytesExceeded { .. }
            | Self::CompressedObjectBytesExceeded { .. }
            | Self::RefDepthExceeded { .. }
            | Self::DirectoryEntryLimitExceeded { .. }
            | Self::NoSourceRefs(_) => None,
        }
    }
}
