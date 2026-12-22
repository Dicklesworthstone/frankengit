//! Native Git object identity: the hashing that produces the `fgit-types`
//! identity types, typed by algorithm.
//!
//! `fgit-types` owns the native identity *values*: `GitOidSha1` and
//! `GitOidSha256` are distinct nominal types with no conversion and no
//! cross-type comparison, and `GitOid` is the erased form that carries the
//! algorithm at runtime. This module deliberately defines no parallel
//! identity type. What it adds is the algorithm as a *type parameter*, so a
//! generic caller can be written once and still be unable to mix formats:
//!
//! ```
//! use fgit_crypto::{GitObjectKind, GitOid, NativeObjectIdentity, Sha1};
//!
//! // `GitOid<Sha1>` is exactly `fgit_types::GitOidSha1`, not a copy of it.
//! let oid: GitOid<Sha1> = GitOid::<Sha1>::of_object(GitObjectKind::Blob, b"");
//! assert_eq!(oid.to_string(), "e69de29bb2d1d6434b8b29ae775ad8c2e48c5391");
//! ```
//!
//! The compile-time boundary is documented on the items it constrains:
//! [`GitOid`] for comparison, [`NativeObjectIdentity::of_object`] for
//! substitution, [`GitObjectHasher`] for finishing into the wrong format,
//! [`parse_git_oid`] for hexadecimal without algorithm context, and
//! [`GitHashAlgorithm`] for the sealed algorithm set. Every one of those
//! `compile_fail` examples sits next to a permitted twin that does compile,
//! so a case cannot pass because the snippet was malformed.

use core::fmt;

use fgit_types::error::TypeRefusal;
use fgit_types::native::{
    GitHashAlgorithm as GitObjectFormat, GitOid as AnyGitOid, GitOidSha1, GitOidSha256,
};

use crate::hashing::{DigestHasher, Sha1Hasher, Sha256Hasher};
use crate::registry::DigestAlgorithm;

/// Sealing module for the closed algorithm set.
#[doc(hidden)]
pub mod closed {
    /// Implemented only by the algorithm markers this crate defines.
    pub trait AlgorithmMarker {}
}

/// A native Git hash algorithm, as a type.
///
/// The trait is sealed: the algorithm set is closed, exactly like the
/// [`DigestAlgorithm`] enumeration it mirrors. A downstream crate cannot add a
/// third Git object format by implementing this trait.
///
/// The two built-in markers do satisfy it, which is the permitted counterpart
/// to the sealed boundary below:
///
/// ```
/// use fgit_crypto::{DigestAlgorithm, GitHashAlgorithm, Sha1, Sha256};
///
/// fn algorithm_of<A: GitHashAlgorithm>() -> DigestAlgorithm {
///     A::ALGORITHM
/// }
/// assert_eq!(algorithm_of::<Sha1>(), DigestAlgorithm::Sha1);
/// assert_eq!(algorithm_of::<Sha256>(), DigestAlgorithm::Sha256);
/// ```
///
/// A downstream marker cannot join the set, because the sealing supertrait is
/// unnameable outside this crate:
///
/// ```compile_fail
/// use fgit_crypto::{DigestAlgorithm, GitHashAlgorithm};
///
/// #[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
/// struct Md5;
///
/// impl GitHashAlgorithm for Md5 {
///     const ALGORITHM: DigestAlgorithm = DigestAlgorithm::Sha1;
///     const OBJECT_FORMAT: fgit_crypto::GitObjectFormat = fgit_crypto::GitObjectFormat::Sha1;
///     const DIGEST_LEN: usize = 16;
///     const HEX_LEN: usize = 32;
///     type Digest = [u8; 16];
///     type Hasher = fgit_crypto::Sha1Hasher;
///     type Oid = fgit_crypto::GitOidSha1;
///     fn oid_from_digest(_digest: Self::Digest) -> Self::Oid {
///         fgit_crypto::GitOidSha1::from_bytes([0; 20])
///     }
///     fn parse_hex(_text: &str) -> Result<Self::Oid, fgit_types::TypeRefusal> {
///         Ok(fgit_crypto::GitOidSha1::from_bytes([0; 20]))
///     }
/// }
/// ```
pub trait GitHashAlgorithm:
    closed::AlgorithmMarker + Copy + Clone + fmt::Debug + Eq + Ord + core::hash::Hash
{
    /// The registry entry for this construction.
    const ALGORITHM: DigestAlgorithm;
    /// The declared repository object format that uses it.
    const OBJECT_FORMAT: GitObjectFormat;
    /// Digest width in bytes.
    const DIGEST_LEN: usize;
    /// Digest width in lowercase hexadecimal characters.
    const HEX_LEN: usize;

    /// Fixed-width digest representation.
    type Digest: Copy + Eq + Ord + core::hash::Hash + fmt::Debug + AsRef<[u8]>;
    /// Streaming hasher producing [`Self::Digest`].
    type Hasher: DigestHasher<Output = Self::Digest> + Clone + fmt::Debug;
    /// The `fgit-types` identity value this algorithm produces.
    type Oid: NativeObjectIdentity<Algorithm = Self>;

    /// Wrap a raw digest as the identity value.
    #[must_use]
    fn oid_from_digest(digest: Self::Digest) -> Self::Oid;

    /// Parse the canonical lowercase hexadecimal form in this algorithm's
    /// domain, delegating to the `fgit-types` decoder.
    fn parse_hex(text: &str) -> Result<Self::Oid, TypeRefusal>;
}

/// The four native Git object types.
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub enum GitObjectKind {
    /// Commit.
    Commit,
    /// Directory listing.
    Tree,
    /// File content.
    Blob,
    /// Annotated tag.
    Tag,
}

impl GitObjectKind {
    /// Every object type, in Git's canonical numeric order.
    pub const ALL: &'static [Self] = &[Self::Commit, Self::Tree, Self::Blob, Self::Tag];

    /// The exact ASCII label Git writes into the object header.
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::Commit => "commit",
            Self::Tree => "tree",
            Self::Blob => "blob",
            Self::Tag => "tag",
        }
    }

    /// Git's canonical numeric object type.
    #[must_use]
    pub const fn type_code(self) -> u8 {
        match self {
            Self::Commit => 1,
            Self::Tree => 2,
            Self::Blob => 3,
            Self::Tag => 4,
        }
    }

    /// Resolve an object type from its header label.
    #[must_use]
    pub fn from_label(label: &str) -> Option<Self> {
        Self::ALL.iter().copied().find(|kind| kind.label() == label)
    }
}

impl fmt::Display for GitObjectKind {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.label())
    }
}

/// Refusal produced while hashing a framed Git object.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub enum GitHashError {
    /// More content was supplied than the header declared.
    DeclaredLengthOverrun {
        /// Length committed into the object header.
        declared: u64,
        /// Total the caller attempted to supply.
        received: u64,
    },
    /// Less content was supplied than the header declared.
    DeclaredLengthShortfall {
        /// Length committed into the object header.
        declared: u64,
        /// Bytes actually supplied.
        received: u64,
    },
}

impl fmt::Display for GitHashError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::DeclaredLengthOverrun { declared, received } => write!(
                formatter,
                "object content overruns the declared length: declared {declared}, received {received}"
            ),
            Self::DeclaredLengthShortfall { declared, received } => write!(
                formatter,
                "object content is shorter than the declared length: declared {declared}, received {received}"
            ),
        }
    }
}

impl std::error::Error for GitHashError {}

/// Native identity computation for one `fgit-types` object-identity type.
///
/// The trait is implemented on the `fgit-types` values themselves, so
/// `GitOid::<A>::of_object(..)` reads as identity construction rather than as
/// a conversion through a second identity type.
pub trait NativeObjectIdentity: Copy + Eq + fmt::Debug + Sized {
    /// The algorithm marker that produces this identity.
    type Algorithm: GitHashAlgorithm<Oid = Self>;

    /// Compute the native identity of a complete Git object.
    ///
    /// The preimage is exactly Git's: type label, space, decimal content
    /// length, a zero byte, then the content.
    ///
    /// An identity may be passed where its own format is required:
    ///
    /// ```
    /// use fgit_crypto::{GitObjectKind, GitOid, NativeObjectIdentity, Sha256};
    ///
    /// fn requires_wide(_oid: GitOid<Sha256>) {}
    /// requires_wide(GitOid::<Sha256>::of_object(GitObjectKind::Blob, b""));
    /// ```
    ///
    /// It may not be substituted for the other format:
    ///
    /// ```compile_fail
    /// use fgit_crypto::{GitObjectKind, GitOid, NativeObjectIdentity, Sha1, Sha256};
    ///
    /// fn requires_wide(_oid: GitOid<Sha256>) {}
    /// requires_wide(GitOid::<Sha1>::of_object(GitObjectKind::Blob, b""));
    /// ```
    #[must_use]
    fn of_object(kind: GitObjectKind, content: &[u8]) -> Self {
        let length = u64::try_from(content.len())
            .expect("a slice length always fits in u64 on supported targets");
        let mut hasher = <<Self::Algorithm as GitHashAlgorithm>::Hasher as DigestHasher>::new();
        hasher.update(&object_header(kind, length));
        hasher.update(content);
        <Self::Algorithm as GitHashAlgorithm>::oid_from_digest(hasher.finish())
    }

    /// Start a streaming identity computation for an object whose length is
    /// known before its content is available.
    #[must_use]
    fn object_hasher(kind: GitObjectKind, declared_len: u64) -> GitObjectHasher<Self::Algorithm> {
        GitObjectHasher::new(kind, declared_len)
    }

    /// The raw digest bytes.
    #[must_use]
    fn digest_bytes(&self) -> &[u8];

    /// Erase into the runtime-tagged form.
    #[must_use]
    fn erase(self) -> AnyGitOid;
}

/// The identity type produced by algorithm `A`.
///
/// This is an alias, not a new type: `GitOid<Sha1>` *is*
/// `fgit_types::GitOidSha1`.
///
/// Two identities in the same format compare:
///
/// ```
/// use fgit_crypto::{GitObjectKind, GitOid, NativeObjectIdentity, Sha1};
///
/// let first = GitOid::<Sha1>::of_object(GitObjectKind::Blob, b"");
/// let second = GitOid::<Sha1>::of_object(GitObjectKind::Blob, b"");
/// assert!(first == second);
/// ```
///
/// Two identities in different formats do not, and the failure is at compile
/// time rather than a comparison that quietly answers `false`:
///
/// ```compile_fail
/// use fgit_crypto::{GitObjectKind, GitOid, NativeObjectIdentity, Sha1, Sha256};
///
/// let narrow = GitOid::<Sha1>::of_object(GitObjectKind::Blob, b"");
/// let wide = GitOid::<Sha256>::of_object(GitObjectKind::Blob, b"");
/// let _ = narrow == wide;
/// ```
pub type GitOid<A> = <A as GitHashAlgorithm>::Oid;

/// Algorithm marker for the SHA-1 Git object format.
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct Sha1;

/// Algorithm marker for the SHA-256 Git object format.
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct Sha256;

impl closed::AlgorithmMarker for Sha1 {}
impl closed::AlgorithmMarker for Sha256 {}

impl GitHashAlgorithm for Sha1 {
    const ALGORITHM: DigestAlgorithm = DigestAlgorithm::Sha1;
    const OBJECT_FORMAT: GitObjectFormat = GitObjectFormat::Sha1;
    const DIGEST_LEN: usize = 20;
    const HEX_LEN: usize = 40;

    type Digest = [u8; 20];
    type Hasher = Sha1Hasher;
    type Oid = GitOidSha1;

    fn oid_from_digest(digest: Self::Digest) -> Self::Oid {
        GitOidSha1::from_bytes(digest)
    }

    fn parse_hex(text: &str) -> Result<Self::Oid, TypeRefusal> {
        GitOidSha1::from_hex(text)
    }
}

impl GitHashAlgorithm for Sha256 {
    const ALGORITHM: DigestAlgorithm = DigestAlgorithm::Sha256;
    const OBJECT_FORMAT: GitObjectFormat = GitObjectFormat::Sha256;
    const DIGEST_LEN: usize = 32;
    const HEX_LEN: usize = 64;

    type Digest = [u8; 32];
    type Hasher = Sha256Hasher;
    type Oid = GitOidSha256;

    fn oid_from_digest(digest: Self::Digest) -> Self::Oid {
        GitOidSha256::from_bytes(digest)
    }

    fn parse_hex(text: &str) -> Result<Self::Oid, TypeRefusal> {
        GitOidSha256::from_hex(text)
    }
}

impl NativeObjectIdentity for GitOidSha1 {
    type Algorithm = Sha1;

    fn digest_bytes(&self) -> &[u8] {
        self.as_bytes().as_slice()
    }

    fn erase(self) -> AnyGitOid {
        AnyGitOid::Sha1(self)
    }
}

impl NativeObjectIdentity for GitOidSha256 {
    type Algorithm = Sha256;

    fn digest_bytes(&self) -> &[u8] {
        self.as_bytes().as_slice()
    }

    fn erase(self) -> AnyGitOid {
        AnyGitOid::Sha256(self)
    }
}

/// Streaming native identity for one framed Git object.
///
/// The declared length is committed into the header before any content byte,
/// which is what makes a mis-declared length a typed refusal instead of a
/// silently different object identity.
///
/// A hasher finishes into its own format's identity:
///
/// ```
/// use fgit_crypto::{GitObjectKind, GitOid, NativeObjectIdentity, Sha1};
///
/// let hasher = GitOid::<Sha1>::object_hasher(GitObjectKind::Blob, 0);
/// let _narrow: GitOid<Sha1> = hasher.finish().unwrap();
/// ```
///
/// It cannot finish into the other format's identity:
///
/// ```compile_fail
/// use fgit_crypto::{GitObjectKind, GitOid, NativeObjectIdentity, Sha1, Sha256};
///
/// let hasher = GitOid::<Sha1>::object_hasher(GitObjectKind::Blob, 0);
/// let _wide: GitOid<Sha256> = hasher.finish().unwrap();
/// ```
#[derive(Clone, Debug)]
pub struct GitObjectHasher<A: GitHashAlgorithm> {
    hasher: A::Hasher,
    declared: u64,
    received: u64,
}

impl<A: GitHashAlgorithm> GitObjectHasher<A> {
    /// Begin hashing an object of `kind` with a declared content length.
    #[must_use]
    pub fn new(kind: GitObjectKind, declared_len: u64) -> Self {
        let mut hasher = <A::Hasher as DigestHasher>::new();
        hasher.update(&object_header(kind, declared_len));
        Self {
            hasher,
            declared: declared_len,
            received: 0,
        }
    }

    /// Content bytes absorbed so far.
    #[must_use]
    pub const fn received(&self) -> u64 {
        self.received
    }

    /// Content bytes the header committed to.
    #[must_use]
    pub const fn declared(&self) -> u64 {
        self.declared
    }

    /// Absorb the next content chunk.
    ///
    /// A chunk that would push the total past the declared length is refused
    /// and not absorbed, so a refused hasher cannot later be finished into a
    /// plausible-looking identity.
    pub fn update(&mut self, chunk: &[u8]) -> Result<(), GitHashError> {
        let chunk_len = u64::try_from(chunk.len())
            .expect("a slice length always fits in u64 on supported targets");
        let total = self.received.saturating_add(chunk_len);
        if total > self.declared {
            return Err(GitHashError::DeclaredLengthOverrun {
                declared: self.declared,
                received: total,
            });
        }
        self.hasher.update(chunk);
        self.received = total;
        Ok(())
    }

    /// Finish and produce the identity, refusing a short object.
    pub fn finish(self) -> Result<A::Oid, GitHashError> {
        if self.received == self.declared {
            Ok(A::oid_from_digest(self.hasher.finish()))
        } else {
            Err(GitHashError::DeclaredLengthShortfall {
                declared: self.declared,
                received: self.received,
            })
        }
    }
}

/// Parse a canonical lowercase hexadecimal identity in a chosen algorithm.
///
/// The algorithm is the type parameter; there is no spelling of this call that
/// leaves it to be inferred from the input width.
///
/// With the algorithm named, parsing proceeds:
///
/// ```
/// use fgit_crypto::{parse_git_oid, Sha1};
///
/// let oid = parse_git_oid::<Sha1>("e69de29bb2d1d6434b8b29ae775ad8c2e48c5391").unwrap();
/// assert_eq!(oid.to_string(), "e69de29bb2d1d6434b8b29ae775ad8c2e48c5391");
/// ```
///
/// Without it the call is ambiguous and does not compile, so no caller can
/// let the input width choose the algorithm:
///
/// ```compile_fail
/// let _ = fgit_crypto::parse_git_oid("e69de29bb2d1d6434b8b29ae775ad8c2e48c5391");
/// ```
pub fn parse_git_oid<A: GitHashAlgorithm>(text: &str) -> Result<A::Oid, TypeRefusal> {
    A::parse_hex(text)
}

/// Compute a native identity when the object format is a runtime value.
#[must_use]
pub fn git_object_id(format: GitObjectFormat, kind: GitObjectKind, content: &[u8]) -> AnyGitOid {
    match format {
        GitObjectFormat::Sha1 => GitOidSha1::of_object(kind, content).erase(),
        GitObjectFormat::Sha256 => GitOidSha256::of_object(kind, content).erase(),
    }
}

/// A Git object body and the native identity computed from exactly these
/// bytes. Only [`Self::identify`] makes one, and the body is never exposed
/// mutably, so holding one proves the identity without hashing the body
/// again (frankengit-fhh5).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct IdentifiedGitObject {
    identity: AnyGitOid,
    kind: GitObjectKind,
    body: Vec<u8>,
    screened: bool,
}

impl IdentifiedGitObject {
    /// Hash `body` as a `kind` object in `format`.
    #[must_use]
    pub fn identify(format: GitObjectFormat, kind: GitObjectKind, body: Vec<u8>) -> Self {
        let identity = git_object_id(format, kind, &body);
        Self {
            identity,
            kind,
            body,
            screened: false,
        }
    }

    /// Hash `body` as a `kind` object in `format`, screening SHA-1 through the
    /// default clean-room collision detector and bypassing screening for
    /// SHA-256.
    pub fn identify_screened(
        format: GitObjectFormat,
        kind: GitObjectKind,
        body: Vec<u8>,
    ) -> Result<Self, crate::defense::CollisionDefenseError> {
        let identity = crate::screened::screened_git_object_id(format, kind, &body)?;
        Ok(Self {
            identity,
            kind,
            body,
            screened: true,
        })
    }

    /// Hash `body` as a `kind` object in `format` with an explicit SHA-1
    /// collision detector. SHA-256 bypasses the detector completely.
    pub fn identify_with_detector(
        format: GitObjectFormat,
        kind: GitObjectKind,
        body: Vec<u8>,
        detector: &mut dyn crate::defense::Sha1CollisionDetector,
    ) -> Result<Self, crate::defense::CollisionDefenseError> {
        let identity =
            crate::screened::screened_git_object_id_with_detector(format, kind, &body, detector)?;
        Ok(Self {
            identity,
            kind,
            body,
            screened: true,
        })
    }

    /// Whether this object's identity passed SHA-1 collision screening (or
    /// used SHA-256, which bypasses SHA-1 screening).
    #[must_use]
    pub const fn is_screened(&self) -> bool {
        self.screened
    }

    /// Returns the typed [`crate::ScreenedGitOid`] proof if this object was
    /// identified through a collision-screened constructor.
    #[must_use]
    pub const fn screened_identity(&self) -> Option<crate::ScreenedGitOid> {
        if self.screened {
            Some(crate::ScreenedGitOid::from_screened_internal(self.identity))
        } else {
            None
        }
    }

    /// The native identity of [`Self::body`].
    #[must_use]
    pub const fn identity(&self) -> AnyGitOid {
        self.identity
    }

    /// The object type the identity was computed for.
    #[must_use]
    pub const fn kind(&self) -> GitObjectKind {
        self.kind
    }

    /// The exact bytes the identity was computed over.
    #[must_use]
    pub fn body(&self) -> &[u8] {
        &self.body
    }

    /// Give up the proof and keep the bytes.
    #[must_use]
    pub fn into_body(self) -> Vec<u8> {
        self.body
    }
}

/// The exact header Git writes before an object's content: type label, space,
/// decimal length, and a terminating zero byte.
pub fn object_header(kind: GitObjectKind, length: u64) -> Vec<u8> {
    let decimal = length.to_string();
    let mut header = Vec::with_capacity(kind.label().len() + decimal.len() + 2);
    header.extend_from_slice(kind.label().as_bytes());
    header.push(b' ');
    header.extend_from_slice(decimal.as_bytes());
    header.push(0);
    header
}

#[cfg(test)]
mod identified_tests {
    use super::{GitObjectFormat, GitObjectKind, IdentifiedGitObject, git_object_id};

    #[test]
    fn an_identified_object_carries_exactly_the_identity_of_its_bytes() {
        for format in [GitObjectFormat::Sha1, GitObjectFormat::Sha256] {
            for kind in [
                GitObjectKind::Blob,
                GitObjectKind::Tree,
                GitObjectKind::Commit,
                GitObjectKind::Tag,
            ] {
                for body in [Vec::new(), b"a".to_vec(), vec![7_u8; 1_000]] {
                    let identified = IdentifiedGitObject::identify(format, kind, body.clone());
                    assert_eq!(identified.identity(), git_object_id(format, kind, &body));
                    assert_eq!(identified.kind(), kind);
                    assert_eq!(identified.body(), body.as_slice());
                    assert_eq!(identified.into_body(), body);
                }
            }
        }
    }
}
