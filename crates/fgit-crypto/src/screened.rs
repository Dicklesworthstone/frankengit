//! Native SHA-1 Git identity computed through a collision-detecting profile.
//!
//! Plan section 11.6 requires SHA-1 repositories to compute the native
//! identity exactly, run it through a collision-detecting path, and fail
//! closed on suspicious evidence. This module is that path. It reuses the
//! same SHA-1 core as the unscreened entry point, so a screened identity and
//! an unscreened identity of the same object are byte-identical whenever the
//! detector reports the message clean; screening adds evidence, it never
//! changes the visible identity.

use core::fmt;

use fgit_types::native::{
    GitHashAlgorithm as GitObjectFormat, GitOid as AnyGitOid, GitOidSha1, GitOidSha256,
};

use crate::defense::{
    BlockVerdict, CollisionDefenseError, CollisionEvidence, CollisionVerdict, DetectorObserver,
    Sha1CollisionDetector,
};
use crate::hashing::{DigestHasher, Sha1Hasher, Sha256Hasher};
use crate::native::{GitHashError, GitObjectKind, NativeObjectIdentity, object_header};
use crate::sha1dc::{Sha1DcHasher, sha1dc_digest};

/// A native Git object identity whose bytes either passed SHA-1 collision
/// screening (or used SHA-256, which bypasses SHA-1 screening) or were lifted
/// from already-admitted canonical storage.
///
/// The inner [`AnyGitOid`] is private so staging and object-admission APIs
/// that accept [`ScreenedGitOid`] cannot be called with an unscreened identity
/// computed by a raw hasher.
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct ScreenedGitOid(AnyGitOid);

impl ScreenedGitOid {
    /// Compute and screen a native Git object identity for `content`.
    ///
    /// SHA-1 objects are screened through the default clean-room `sha1dc`
    /// detector and fail closed on suspected collision attacks. SHA-256
    /// objects bypass SHA-1 collision detection.
    pub fn screen(
        format: GitObjectFormat,
        kind: GitObjectKind,
        content: &[u8],
    ) -> Result<Self, CollisionDefenseError> {
        screened_git_object_id(format, kind, content).map(Self)
    }

    /// Compute and screen a native Git object identity with an explicit SHA-1
    /// collision detector. SHA-256 bypasses the detector.
    pub fn screen_with_detector(
        format: GitObjectFormat,
        kind: GitObjectKind,
        content: &[u8],
        detector: &mut dyn Sha1CollisionDetector,
    ) -> Result<Self, CollisionDefenseError> {
        screened_git_object_id_with_detector(format, kind, content, detector).map(Self)
    }

    /// Lift an identity that was already admitted into canonical storage.
    ///
    /// Callers MUST use this ONLY for bytes read back from canonical local
    /// storage so stored-object reads do not pay for SHA-1 collision screening
    /// a second time. Never call this on untrusted incoming bytes.
    #[must_use]
    pub const fn from_admitted_store(identity: AnyGitOid) -> Self {
        Self(identity)
    }

    pub(crate) const fn from_screened_internal(identity: AnyGitOid) -> Self {
        Self(identity)
    }

    /// Underlying native object identity.
    #[must_use]
    pub const fn as_oid(self) -> AnyGitOid {
        self.0
    }

    /// Consume the proof wrapper and return the underlying [`AnyGitOid`].
    #[must_use]
    pub const fn into_oid(self) -> AnyGitOid {
        self.0
    }

    /// Object hash domain of the screened identity.
    #[must_use]
    pub const fn algorithm(self) -> GitObjectFormat {
        self.0.algorithm()
    }
}

impl fmt::Display for ScreenedGitOid {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(&self.0, formatter)
    }
}

/// Which SHA-1 identity path a caller is asking for.
///
/// [`Self::Unscreened`] exists so that "no detector is installed" is a value a
/// caller can hold and pass, rather than a silent default. Asking for a
/// screened identity while holding it is refused.
pub enum Sha1IdentityProfile<'d> {
    /// No collision-detecting profile is installed.
    Unscreened,
    /// The supplied detector screens every compression block.
    Screened(&'d mut dyn Sha1CollisionDetector),
}

/// Compute a native SHA-1 Git identity under a collision-defense profile.
///
/// Fails closed in both directions: with no detector installed the identity is
/// refused as unscreened, and with a detector that reports evidence the
/// identity is refused as suspected. It never returns an identity that was not
/// actually screened.
pub fn sha1_git_oid_with_profile(
    kind: GitObjectKind,
    content: &[u8],
    profile: Sha1IdentityProfile<'_>,
) -> Result<GitOidSha1, CollisionDefenseError> {
    match profile {
        Sha1IdentityProfile::Unscreened => Err(CollisionDefenseError::DetectorUnavailable),
        Sha1IdentityProfile::Screened(detector) => screened_sha1_git_oid(kind, content, detector),
    }
}

/// Compute a native SHA-1 Git identity with an installed detector.
pub fn screened_sha1_git_oid(
    kind: GitObjectKind,
    content: &[u8],
    detector: &mut dyn Sha1CollisionDetector,
) -> Result<GitOidSha1, CollisionDefenseError> {
    let length = u64::try_from(content.len())
        .expect("a slice length always fits in u64 on supported targets");
    let header = object_header(kind, length);
    let digest = screened_sha1_over_parts(&[&header, content], detector)?;
    Ok(GitOidSha1::from_bytes(digest))
}

/// Compute a screened SHA-1 digest over a raw message.
pub fn screened_sha1_digest(
    message: &[u8],
    detector: &mut dyn Sha1CollisionDetector,
) -> Result<[u8; 20], CollisionDefenseError> {
    screened_sha1_over_parts(&[message], detector)
}

/// Compute a native SHA-1 Git identity using the default clean-room
/// [`Sha1DcHasher`] in [`crate::Sha1DcMode::StrictFailClosed`] mode.
pub fn screened_sha1_git_oid_default(
    kind: GitObjectKind,
    content: &[u8],
) -> Result<GitOidSha1, CollisionDefenseError> {
    let length = u64::try_from(content.len())
        .expect("a slice length always fits in u64 on supported targets");
    let header = object_header(kind, length);
    let mut hasher = Sha1DcHasher::strict();
    hasher.update(&header)?;
    hasher.update(content)?;
    hasher.finish().map(GitOidSha1::from_bytes)
}

/// Compute a screened SHA-1 digest over a raw message using the default
/// clean-room [`Sha1DcHasher`].
pub fn screened_sha1_digest_default(message: &[u8]) -> Result<[u8; 20], CollisionDefenseError> {
    sha1dc_digest(message)
}

/// Compute a native Git object identity for a runtime object format, screening
/// SHA-1 through the default clean-room [`Sha1DcHasher`] and bypassing
/// collision detection entirely for SHA-256.
pub fn screened_git_object_id(
    format: GitObjectFormat,
    kind: GitObjectKind,
    content: &[u8],
) -> Result<AnyGitOid, CollisionDefenseError> {
    match format {
        GitObjectFormat::Sha1 => screened_sha1_git_oid_default(kind, content).map(AnyGitOid::Sha1),
        GitObjectFormat::Sha256 => Ok(GitOidSha256::of_object(kind, content).erase()),
    }
}

/// Compute a native Git object identity for a runtime object format using an
/// explicit SHA-1 collision detector. SHA-256 bypasses the detector completely.
pub fn screened_git_object_id_with_detector(
    format: GitObjectFormat,
    kind: GitObjectKind,
    content: &[u8],
    detector: &mut dyn Sha1CollisionDetector,
) -> Result<AnyGitOid, CollisionDefenseError> {
    match format {
        GitObjectFormat::Sha1 => {
            screened_sha1_git_oid(kind, content, detector).map(AnyGitOid::Sha1)
        }
        GitObjectFormat::Sha256 => Ok(GitOidSha256::of_object(kind, content).erase()),
    }
}

/// Output of read-only forensic Git object identity inspection.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub struct ForensicGitObjectId {
    /// Exact native Git object identity.
    pub oid: AnyGitOid,
    /// Confirmed SHA-1 collision witness, if any (`None` for clean SHA-1 and
    /// always `None` for SHA-256).
    pub collision: Option<CollisionEvidence>,
}

/// Compute a native Git object identity in read-only forensic mode without
/// failing closed on collision evidence. Never use this result to admit refs.
#[must_use]
pub fn screened_git_object_id_forensic(
    format: GitObjectFormat,
    kind: GitObjectKind,
    content: &[u8],
) -> ForensicGitObjectId {
    match format {
        GitObjectFormat::Sha1 => {
            let length = u64::try_from(content.len())
                .expect("a slice length always fits in u64 on supported targets");
            let header = object_header(kind, length);
            let mut hasher = Sha1DcHasher::forensic();
            let _ = hasher.update(&header);
            let _ = hasher.update(content);
            let result = hasher.finish_forensic();
            ForensicGitObjectId {
                oid: GitOidSha1::from_bytes(result.digest).erase(),
                collision: result.collision,
            }
        }
        GitObjectFormat::Sha256 => ForensicGitObjectId {
            oid: GitOidSha256::of_object(kind, content).erase(),
            collision: None,
        },
    }
}

/// Refusal produced while streaming a screened framed Git object.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub enum ScreenedGitHashError {
    /// Declared object-length framing error.
    Framing(GitHashError),
    /// SHA-1 collision-defense refusal.
    Collision(CollisionDefenseError),
}

impl fmt::Display for ScreenedGitHashError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Framing(error) => write!(formatter, "{error}"),
            Self::Collision(error) => write!(formatter, "{error}"),
        }
    }
}

impl std::error::Error for ScreenedGitHashError {}

impl From<GitHashError> for ScreenedGitHashError {
    fn from(value: GitHashError) -> Self {
        Self::Framing(value)
    }
}

impl From<CollisionDefenseError> for ScreenedGitHashError {
    fn from(value: CollisionDefenseError) -> Self {
        Self::Collision(value)
    }
}

#[derive(Clone, Debug)]
enum ScreenedBackend {
    Sha1(Sha1DcHasher),
    Sha256(Sha256Hasher),
}

/// Streaming native identity hasher for one framed Git object that screens
/// SHA-1 through [`Sha1DcHasher`] and bypasses collision detection for SHA-256.
#[derive(Clone, Debug)]
pub struct ScreenedGitObjectHasher {
    backend: ScreenedBackend,
    declared: u64,
    received: u64,
}

impl ScreenedGitObjectHasher {
    /// Begin streaming an object of `kind` and `declared_len` in `format`.
    #[must_use]
    pub fn new(format: GitObjectFormat, kind: GitObjectKind, declared_len: u64) -> Self {
        let header = object_header(kind, declared_len);
        let backend = match format {
            GitObjectFormat::Sha1 => {
                let mut hasher = Sha1DcHasher::strict();
                // The Git header is at most 28 bytes (< 64-byte block), so it
                // buffers without compressing or triggering collision checks.
                let _ = hasher.update(&header);
                ScreenedBackend::Sha1(hasher)
            }
            GitObjectFormat::Sha256 => {
                let mut hasher = Sha256Hasher::new();
                hasher.update(&header);
                ScreenedBackend::Sha256(hasher)
            }
        };
        Self {
            backend,
            declared: declared_len,
            received: 0,
        }
    }

    /// Content bytes absorbed so far.
    #[must_use]
    pub const fn received(&self) -> u64 {
        self.received
    }

    /// Content bytes declared in the Git object header.
    #[must_use]
    pub const fn declared(&self) -> u64 {
        self.declared
    }

    /// Absorb the next content chunk, refusing length overruns and SHA-1
    /// collision attacks fail-closed.
    pub fn update(&mut self, chunk: &[u8]) -> Result<(), ScreenedGitHashError> {
        let chunk_len = u64::try_from(chunk.len())
            .expect("a slice length always fits in u64 on supported targets");
        let total = self.received.saturating_add(chunk_len);
        if total > self.declared {
            return Err(ScreenedGitHashError::Framing(
                GitHashError::DeclaredLengthOverrun {
                    declared: self.declared,
                    received: total,
                },
            ));
        }
        match &mut self.backend {
            ScreenedBackend::Sha1(hasher) => hasher.update(chunk)?,
            ScreenedBackend::Sha256(hasher) => hasher.update(chunk),
        }
        self.received = total;
        Ok(())
    }

    /// Finish the framed object, refusing length shortfalls and SHA-1
    /// collision attacks fail-closed, and return a typed [`ScreenedGitOid`].
    pub fn finish_screened(self) -> Result<ScreenedGitOid, ScreenedGitHashError> {
        self.finish().map(ScreenedGitOid)
    }

    /// Finish the framed object, refusing length shortfalls and SHA-1
    /// collision attacks fail-closed.
    pub fn finish(self) -> Result<AnyGitOid, ScreenedGitHashError> {
        if self.received != self.declared {
            return Err(ScreenedGitHashError::Framing(
                GitHashError::DeclaredLengthShortfall {
                    declared: self.declared,
                    received: self.received,
                },
            ));
        }
        match self.backend {
            ScreenedBackend::Sha1(hasher) => {
                let digest = hasher.finish()?;
                Ok(GitOidSha1::from_bytes(digest).erase())
            }
            ScreenedBackend::Sha256(hasher) => {
                Ok(GitOidSha256::from_bytes(hasher.finish()).erase())
            }
        }
    }
}

fn screened_sha1_over_parts(
    parts: &[&[u8]],
    detector: &mut dyn Sha1CollisionDetector,
) -> Result<[u8; 20], CollisionDefenseError> {
    let mut observer = DetectorObserver { detector };
    let mut hasher = Sha1Hasher::new();
    for part in parts {
        if let BlockVerdict::Suspected(evidence) = hasher.update_observed(part, &mut observer) {
            return Err(CollisionDefenseError::Suspected(evidence));
        }
    }
    let digest = hasher
        .finish_observed(&mut observer)
        .map_err(CollisionDefenseError::Suspected)?;
    match observer.detector.finish() {
        CollisionVerdict::Clean => Ok(digest),
        CollisionVerdict::Suspected(evidence) => Err(CollisionDefenseError::Suspected(evidence)),
    }
}

#[cfg(test)]
mod tests {
    use fgit_types::native::GitOidSha1;

    use super::{
        Sha1IdentityProfile, screened_sha1_digest, screened_sha1_git_oid, sha1_git_oid_with_profile,
    };
    use crate::defense::{CollisionDefenseError, Sha1CollisionDetector};
    use crate::hashing::sha1_digest;
    use crate::native::{GitObjectKind, NativeObjectIdentity};
    use crate::testing::{CleanDouble, RecordingDouble, SuspectAtBlock, SuspectAtFinish};

    const EMPTY_BLOB: &str = "e69de29bb2d1d6434b8b29ae775ad8c2e48c5391";

    #[test]
    fn screening_without_a_detector_is_refused() {
        let refused =
            sha1_git_oid_with_profile(GitObjectKind::Blob, b"", Sha1IdentityProfile::Unscreened);
        assert_eq!(refused, Err(CollisionDefenseError::DetectorUnavailable));
    }

    #[test]
    fn screening_with_a_detector_proceeds_to_the_same_identity() {
        // The permitted counterpart of the refusal above: identical call, one
        // detector installed. Screening must add evidence, never change the
        // visible identity.
        let mut detector = CleanDouble::new();
        let screened = sha1_git_oid_with_profile(
            GitObjectKind::Blob,
            b"",
            Sha1IdentityProfile::Screened(&mut detector),
        )
        .expect("a clean detector permits the identity");
        assert_eq!(screened.to_string(), EMPTY_BLOB);
        assert_eq!(screened, GitOidSha1::of_object(GitObjectKind::Blob, b""));
        assert_eq!(detector.blocks(), 1, "the empty blob is one padded block");
        assert!(
            detector.finished(),
            "the whole-message verdict is requested"
        );
    }

    #[test]
    fn screened_and_unscreened_agree_across_block_boundaries() {
        for length in [0_usize, 1, 55, 56, 63, 64, 65, 119, 120, 200] {
            let content = vec![b'a'; length];
            let mut detector = CleanDouble::new();
            let screened = screened_sha1_git_oid(GitObjectKind::Blob, &content, &mut detector)
                .expect("a clean detector permits the identity");
            assert_eq!(
                screened,
                GitOidSha1::of_object(GitObjectKind::Blob, &content),
                "length {length}"
            );
        }
    }

    #[test]
    fn block_evidence_fails_closed() {
        let content = [b'a'; 200];
        let mut detector = SuspectAtBlock::new(1);
        let refused = screened_sha1_git_oid(GitObjectKind::Blob, &content, &mut detector)
            .expect_err("evidence must refuse the identity");
        match refused {
            CollisionDefenseError::Suspected(evidence) => assert_eq!(evidence.block_index, 1),
            CollisionDefenseError::DetectorUnavailable => {
                panic!("a detector was installed, so this is not an availability refusal")
            }
        }
    }

    #[test]
    fn whole_message_evidence_fails_closed() {
        let mut detector = SuspectAtFinish::new();
        let refused = screened_sha1_digest(b"abc", &mut detector)
            .expect_err("whole-message evidence must refuse the digest");
        assert!(matches!(refused, CollisionDefenseError::Suspected(_)));
    }

    #[test]
    fn a_detector_that_never_fires_permits_the_same_digest() {
        let mut detector = SuspectAtBlock::new(99);
        let digest = screened_sha1_digest(b"abc", &mut detector)
            .expect("evidence configured for a block this message never reaches");
        assert_eq!(digest, sha1_digest(b"abc"));
    }

    #[test]
    fn the_hook_exposes_real_compression_state() {
        // A detector that could not see genuine internal state would be a
        // decorative hook. This asserts the first chaining value is the FIPS
        // 180-4 SHA-1 initial state, that the schedule holds the padded
        // message words, and that the expansion recurrence holds.
        let mut detector = RecordingDouble::new();
        screened_sha1_digest(b"abc", &mut detector).expect("a recording detector is clean");
        let observed = detector.observed();
        assert_eq!(
            observed.len(),
            1,
            "a three-byte message is one padded block"
        );

        let block = &observed[0];
        assert_eq!(block.block_index, 0);
        assert_eq!(
            block.chaining_value,
            [
                0x6745_2301,
                0xEFCD_AB89,
                0x98BA_DCFE,
                0x1032_5476,
                0xC3D2_E1F0
            ],
            "the first block enters with the published initial hash value"
        );
        assert_eq!(
            block.schedule[0], 0x6162_6380,
            "`abc` followed by the padding bit"
        );
        for word in &block.schedule[1..15] {
            assert_eq!(*word, 0, "the padding between the message and the length");
        }
        assert_eq!(block.schedule[15], 24, "three bytes is twenty-four bits");
        for index in 16..80 {
            let expected = (block.schedule[index - 3]
                ^ block.schedule[index - 8]
                ^ block.schedule[index - 14]
                ^ block.schedule[index - 16])
                .rotate_left(1);
            assert_eq!(block.schedule[index], expected, "expansion at {index}");
        }
    }

    #[test]
    fn a_multi_block_message_is_shown_to_the_detector_in_order() {
        let content = [b'a'; 200];
        let mut detector = RecordingDouble::new();
        screened_sha1_digest(&content, &mut detector).expect("a recording detector is clean");
        let observed = detector.observed();
        assert_eq!(observed.len(), 4, "200 bytes plus padding is four blocks");
        for (index, block) in observed.iter().enumerate() {
            assert_eq!(
                block.block_index,
                u64::try_from(index).expect("a block index fits in u64"),
                "block indices are consecutive"
            );
        }
        assert_ne!(
            observed[1].chaining_value, observed[0].chaining_value,
            "each block enters with the previous block's output"
        );
    }

    #[test]
    fn a_detector_is_a_trait_object_so_a_real_profile_can_replace_the_double() {
        let mut double = CleanDouble::new();
        let detector: &mut dyn Sha1CollisionDetector = &mut double;
        let digest = screened_sha1_digest(b"abc", detector).expect("a clean detector permits");
        assert_eq!(digest, sha1_digest(b"abc"));
    }
}
