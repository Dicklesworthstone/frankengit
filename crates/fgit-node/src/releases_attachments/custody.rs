//! Immutable content-addressed custody for native release assets and
//! issue/PR/comment attachments (`frankengit-epic-zy8q.32`).
//!
//! Backed by `fgit_object_fabric::artifact::storage::LocalArtifactStore`
//! (see `docs/LOCAL_ARTIFACT_STORAGE.md`) under `<storage_root>/forge-custody`
//! with two separate trust domains (`forge-release-assets-v1` and
//! `forge-attachments-v1`). No second database is introduced.
//!
//! Two operational facts bound this choice:
//! 1. `LocalArtifactStore` caps one payload at 64 MiB by default and 512 MiB
//!    at most, while GitHub accepts release assets up to 2 GiB. Any payload
//!    above the active ceiling is refused before publication with
//!    [`ReleaseAttachmentRefusal::PayloadCeilingExceeded`] naming the ceiling.
//! 2. `LocalArtifactStore` originally lacked deletion; `fg gc` extends custody
//!    reclamation via `list_entries` and `delete_unretained`, taking roots
//!    strictly from the freshly authenticated set of live canonical records
//!    (`AGENTS.md` §5.5).

use std::fs::{self, File, OpenOptions};
use std::io::{self, Cursor, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

static NEXT_EXPORT_STAGE: AtomicU64 = AtomicU64::new(1);

use fgit_crypto::{DigestHasher, Sha256Hasher};
#[cfg(unix)]
use fgit_object_fabric::artifact::storage::{
    ArtifactOperation, ArtifactPut, ArtifactScope, ArtifactStorageError, DEFAULT_PAYLOAD_BYTES,
    LocalArtifactStore, MAX_BUFFERED_PAYLOAD_BYTES, MAX_PAYLOAD_BYTES, VerifiedArtifactReader,
};
use fgit_object_fabric::artifact::{
    ArtifactIdentity, ArtifactPayloadKind, MediaType, RetentionProfile,
};
use fgit_types::{
    Digest, DigestAlgorithmId, DigestBytes, RepositoryId, RepositoryIncarnationId, TenantId,
};

use super::ReleaseAttachmentRefusal;

/// Trust domain isolating release asset bytes inside `<storage_root>/forge-custody`.
pub const RELEASE_ASSET_TRUST_DOMAIN: &str = "forge-release-assets-v1";
/// Trust domain isolating attachment bytes inside `<storage_root>/forge-custody`.
pub const ATTACHMENT_TRUST_DOMAIN: &str = "forge-attachments-v1";
/// Subdirectory under `<storage_root>` holding private (`0700`) artifact custody.
pub const FORGE_CUSTODY_SUBDIR: &str = "forge-custody";

/// Default per-asset / per-attachment byte ceiling (64 MiB).
#[cfg(unix)]
pub const DEFAULT_MAX_CUSTODY_BYTES: u64 = DEFAULT_PAYLOAD_BYTES;
#[cfg(not(unix))]
pub const DEFAULT_MAX_CUSTODY_BYTES: u64 = 64 * 1024 * 1024;

/// Hard maximum per-asset / per-attachment byte ceiling (512 MiB).
#[cfg(unix)]
pub const HARD_MAX_CUSTODY_BYTES: u64 = MAX_PAYLOAD_BYTES;
#[cfg(not(unix))]
pub const HARD_MAX_CUSTODY_BYTES: u64 = 512 * 1024 * 1024;

/// Maximum buffered read size (64 MiB); larger payloads stream via `open_verified_reader`.
#[cfg(unix)]
pub const MAX_BUFFERED_CUSTODY_BYTES: u64 = MAX_BUFFERED_PAYLOAD_BYTES;
#[cfg(not(unix))]
pub const MAX_BUFFERED_CUSTODY_BYTES: u64 = 64 * 1024 * 1024;

/// Which custody trust domain owns a payload.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd)]
pub enum CustodyDomain {
    ReleaseAsset,
    Attachment,
}

impl CustodyDomain {
    #[must_use]
    pub const fn trust_domain(self) -> &'static str {
        match self {
            Self::ReleaseAsset => RELEASE_ASSET_TRUST_DOMAIN,
            Self::Attachment => ATTACHMENT_TRUST_DOMAIN,
        }
    }

    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::ReleaseAsset => "release_asset",
            Self::Attachment => "attachment",
        }
    }
}

/// Deterministic `ArtifactIdentity` for a verified `(sha256, byte_length)` payload.
///
/// Fixing the custody envelope's media type to `application/octet-stream` (just
/// like `LfsStore`) ensures the custody `artifact_id` is a deterministic 1-to-1
/// function of `(sha256, byte_length)` within each trust domain so GC root
/// matching against canonical live records is exact and immune to MIME aliasing.
/// The rich user-supplied `media_type` is validated and recorded in canonical
/// forge state.
#[must_use]
pub fn custody_identity(sha256: [u8; 32], byte_length: u64) -> ArtifactIdentity {
    let digest = Digest::new(
        DigestAlgorithmId::try_new(2).expect("registered SHA-256"),
        DigestBytes::try_new(&sha256).expect("32-byte SHA-256"),
    );
    ArtifactIdentity::new(
        digest,
        byte_length,
        MediaType::parse("application/octet-stream").expect("constant media type"),
        ArtifactPayloadKind::ReleaseAsset,
        None,
        None,
        None,
        RetentionProfile::ReleasePermanent,
    )
}

/// Returns the deterministic custody artifact ID (file stem in `LocalArtifactStore`).
#[must_use]
pub fn custody_artifact_id(sha256: [u8; 32], byte_length: u64) -> Digest {
    *custody_identity(sha256, byte_length).artifact_id()
}

/// Validate a configured per-asset / per-attachment byte ceiling.
pub const fn validate_ceiling(ceiling: u64) -> Result<u64, ReleaseAttachmentRefusal> {
    if ceiling == 0 || ceiling > HARD_MAX_CUSTODY_BYTES {
        return Err(ReleaseAttachmentRefusal::PayloadCeilingExceeded {
            observed: ceiling,
            ceiling: HARD_MAX_CUSTODY_BYTES,
        });
    }
    Ok(ceiling)
}

/// Resolve `<canonical_storage_root>/forge-custody` without creating directories.
pub fn custody_root_if_present(
    storage_root: &Path,
) -> Result<Option<PathBuf>, ReleaseAttachmentRefusal> {
    let canonical =
        fs::canonicalize(storage_root).map_err(|err| ReleaseAttachmentRefusal::CustodyIo {
            operation: "canonicalize_storage_root",
            detail: err.to_string(),
        })?;
    let root = canonical.join(FORGE_CUSTODY_SUBDIR);
    match fs::symlink_metadata(&root) {
        Ok(meta) if meta.file_type().is_dir() && !meta.file_type().is_symlink() => Ok(Some(root)),
        Ok(_) => Err(ReleaseAttachmentRefusal::UnsafeCustodyPath(
            "forge-custody root must be a private regular directory",
        )),
        Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(err) => Err(ReleaseAttachmentRefusal::CustodyIo {
            operation: "stat_custody_root",
            detail: err.to_string(),
        }),
    }
}

/// Create `<canonical_storage_root>/forge-custody` with private `0700` permissions if absent.
pub fn ensure_private_custody_root(
    storage_root: &Path,
) -> Result<PathBuf, ReleaseAttachmentRefusal> {
    let canonical =
        fs::canonicalize(storage_root).map_err(|err| ReleaseAttachmentRefusal::CustodyIo {
            operation: "canonicalize_storage_root",
            detail: err.to_string(),
        })?;
    let root = canonical.join(FORGE_CUSTODY_SUBDIR);
    match fs::symlink_metadata(&root) {
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
                return Err(ReleaseAttachmentRefusal::UnsafeCustodyPath(
                    "forge-custody root must be a private regular directory",
                ));
            }
            #[cfg(unix)]
            {
                use std::os::unix::fs::MetadataExt;
                if meta.mode() & 0o777 != 0o700 {
                    return Err(ReleaseAttachmentRefusal::UnsafeCustodyPath(
                        "forge-custody root must have 0700 permissions",
                    ));
                }
            }
            Ok(root)
        }
        Err(err) if err.kind() == io::ErrorKind::NotFound => {
            #[cfg(unix)]
            {
                use std::os::unix::fs::DirBuilderExt;
                match fs::DirBuilder::new().mode(0o700).create(&root) {
                    Ok(()) => {
                        crate::durable_fs::sync_dir_strict(
                            &canonical,
                            "create_custody_root",
                            "release_attachment_custody",
                        )
                        .map_err(|e| {
                            ReleaseAttachmentRefusal::CustodyIo {
                                operation: "sync_custody_root_parent",
                                detail: e.to_string(),
                            }
                        })?;
                        Ok(root)
                    }
                    Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {
                        ensure_private_custody_root(storage_root)
                    }
                    Err(e) => Err(ReleaseAttachmentRefusal::CustodyIo {
                        operation: "create_custody_root",
                        detail: e.to_string(),
                    }),
                }
            }
            #[cfg(not(unix))]
            {
                Err(ReleaseAttachmentRefusal::CustodyUnavailable(
                    "forge custody requires Unix private directory permissions",
                ))
            }
        }
        Err(err) => Err(ReleaseAttachmentRefusal::CustodyIo {
            operation: "stat_custody_root",
            detail: err.to_string(),
        }),
    }
}

/// Scoped immutable custody store for one repository incarnation and trust domain.
#[cfg(unix)]
#[derive(Clone, Debug)]
pub struct ForgeCustodyStore {
    store: LocalArtifactStore,
    domain: CustodyDomain,
    max_payload_bytes: u64,
}

#[cfg(unix)]
impl ForgeCustodyStore {
    /// Open (creating `<storage_root>/forge-custody` as `0700` if absent).
    pub fn open_or_create(
        storage_root: &Path,
        tenant: TenantId,
        repository: RepositoryId,
        incarnation: RepositoryIncarnationId,
        domain: CustodyDomain,
        max_payload_bytes: u64,
    ) -> Result<Self, ReleaseAttachmentRefusal> {
        let ceiling = validate_ceiling(max_payload_bytes)?;
        let root = ensure_private_custody_root(storage_root)?;
        let scope = ArtifactScope::new(tenant, repository, incarnation, domain.trust_domain())
            .map_err(|err| map_storage_error(err, ceiling))?;
        let store = LocalArtifactStore::open(&root, scope)
            .map_err(|err| map_storage_error(err, ceiling))?;
        Ok(Self {
            store,
            domain,
            max_payload_bytes: ceiling,
        })
    }

    /// Open only if `<storage_root>/forge-custody` already exists (returns `Ok(None)` otherwise).
    pub fn open_if_present(
        storage_root: &Path,
        tenant: TenantId,
        repository: RepositoryId,
        incarnation: RepositoryIncarnationId,
        domain: CustodyDomain,
        max_payload_bytes: u64,
    ) -> Result<Option<Self>, ReleaseAttachmentRefusal> {
        let ceiling = validate_ceiling(max_payload_bytes)?;
        let Some(root) = custody_root_if_present(storage_root)? else {
            return Ok(None);
        };
        let scope = ArtifactScope::new(tenant, repository, incarnation, domain.trust_domain())
            .map_err(|err| map_storage_error(err, ceiling))?;
        let store = LocalArtifactStore::open(&root, scope)
            .map_err(|err| map_storage_error(err, ceiling))?;
        Ok(Some(Self {
            store,
            domain,
            max_payload_bytes: ceiling,
        }))
    }

    #[must_use]
    pub const fn domain(&self) -> CustodyDomain {
        self.domain
    }

    #[must_use]
    pub const fn max_payload_bytes(&self) -> u64 {
        self.max_payload_bytes
    }

    /// Verify exact length, ceiling, and SHA-256 of an in-memory buffer and commit
    /// it atomically into content-addressed custody.
    pub fn put_verified_bytes(
        &self,
        declared_sha256: [u8; 32],
        declared_length: u64,
        bytes: &[u8],
        timeout: Duration,
        live: &dyn Fn() -> bool,
    ) -> Result<ArtifactPut, ReleaseAttachmentRefusal> {
        let observed_length = bytes.len() as u64;
        if declared_length > self.max_payload_bytes {
            return Err(ReleaseAttachmentRefusal::PayloadCeilingExceeded {
                observed: declared_length,
                ceiling: self.max_payload_bytes,
            });
        }
        if observed_length > self.max_payload_bytes {
            return Err(ReleaseAttachmentRefusal::PayloadCeilingExceeded {
                observed: observed_length,
                ceiling: self.max_payload_bytes,
            });
        }
        if observed_length != declared_length {
            return Err(ReleaseAttachmentRefusal::LengthMismatch {
                declared: declared_length,
                observed: observed_length,
            });
        }
        let observed_sha256 = fgit_crypto::sha256_digest(bytes);
        if observed_sha256 != declared_sha256 {
            return Err(ReleaseAttachmentRefusal::DigestMismatch {
                declared: declared_sha256,
                observed: observed_sha256,
            });
        }
        let identity = custody_identity(declared_sha256, declared_length);
        let op = ArtifactOperation::new(self.max_payload_bytes, timeout, live)
            .map_err(|err| map_storage_error(err, self.max_payload_bytes))?;
        let mut cursor = Cursor::new(bytes);
        self.store
            .put_reader(&identity, &mut cursor, &op)
            .map_err(|err| map_storage_error(err, self.max_payload_bytes))
    }

    /// Stream an upload directly into content-addressed custody while enforcing the
    /// active byte ceiling, exact declared byte length, and exact SHA-256 digest.
    ///
    /// Never publishes a custody link if length, ceiling, or digest verification fails.
    pub fn put_verified_reader(
        &self,
        declared_sha256: [u8; 32],
        declared_length: u64,
        reader: &mut impl Read,
        timeout: Duration,
        live: &dyn Fn() -> bool,
    ) -> Result<ArtifactPut, ReleaseAttachmentRefusal> {
        if declared_length > self.max_payload_bytes {
            return Err(ReleaseAttachmentRefusal::PayloadCeilingExceeded {
                observed: declared_length,
                ceiling: self.max_payload_bytes,
            });
        }
        let identity = custody_identity(declared_sha256, declared_length);
        let op = ArtifactOperation::new(self.max_payload_bytes, timeout, live)
            .map_err(|err| map_storage_error(err, self.max_payload_bytes))?;
        let mut observer = ObservingReader::new(reader, self.max_payload_bytes);
        match self.store.put_reader(&identity, &mut observer, &op) {
            Ok(outcome) => Ok(outcome),
            Err(_) if observer.bytes_read > self.max_payload_bytes => {
                Err(ReleaseAttachmentRefusal::PayloadCeilingExceeded {
                    observed: observer.bytes_read,
                    ceiling: self.max_payload_bytes,
                })
            }
            Err(ArtifactStorageError::PayloadMismatch) => {
                let bytes_read = observer.bytes_read;
                if bytes_read == declared_length {
                    let observed_sha256 = observer.finish_sha256();
                    if observed_sha256 == declared_sha256 {
                        Err(ReleaseAttachmentRefusal::LengthMismatch {
                            declared: declared_length,
                            observed: bytes_read,
                        })
                    } else {
                        Err(ReleaseAttachmentRefusal::DigestMismatch {
                            declared: declared_sha256,
                            observed: observed_sha256,
                        })
                    }
                } else {
                    Err(ReleaseAttachmentRefusal::LengthMismatch {
                        declared: declared_length,
                        observed: bytes_read,
                    })
                }
            }
            Err(ArtifactStorageError::Io {
                kind: io::ErrorKind::UnexpectedEof,
                ..
            }) => Err(ReleaseAttachmentRefusal::LengthMismatch {
                declared: declared_length,
                observed: observer.bytes_read,
            }),
            Err(ArtifactStorageError::PayloadLimit) => {
                Err(ReleaseAttachmentRefusal::PayloadCeilingExceeded {
                    observed: observer.bytes_read.max(declared_length),
                    ceiling: self.max_payload_bytes,
                })
            }
            Err(err) => Err(map_storage_error(err, self.max_payload_bytes)),
        }
    }

    /// Verify and read an entire custody payload into memory (up to 64 MiB).
    pub fn read_verified_bytes(
        &self,
        sha256: [u8; 32],
        byte_length: u64,
        timeout: Duration,
        live: &dyn Fn() -> bool,
    ) -> Result<Vec<u8>, ReleaseAttachmentRefusal> {
        let ceiling = MAX_BUFFERED_CUSTODY_BYTES.min(self.max_payload_bytes);
        if byte_length > ceiling {
            return Err(ReleaseAttachmentRefusal::PayloadCeilingExceeded {
                observed: byte_length,
                ceiling,
            });
        }
        let identity = custody_identity(sha256, byte_length);
        let op = ArtifactOperation::new(ceiling, timeout, live)
            .map_err(|err| map_storage_error(err, ceiling))?;
        let (observed, bytes) = self
            .store
            .read_payload(identity.artifact_id(), &op)
            .map_err(|err| map_storage_error(err, ceiling))?;
        if observed != identity {
            return Err(ReleaseAttachmentRefusal::CustodyIntegrityMismatch);
        }
        Ok(bytes)
    }

    /// Open a streaming verified reader (supports up to 512 MiB without buffering).
    pub fn open_verified_reader<'op, 'live>(
        &self,
        sha256: [u8; 32],
        byte_length: u64,
        op: &'op ArtifactOperation<'live>,
    ) -> Result<VerifiedArtifactReader<'op, 'live>, ReleaseAttachmentRefusal> {
        let identity = custody_identity(sha256, byte_length);
        let reader = self
            .store
            .open_verified_payload(identity.artifact_id(), op)
            .map_err(|err| map_storage_error(err, self.max_payload_bytes))?;
        if reader.identity() != &identity {
            return Err(ReleaseAttachmentRefusal::CustodyIntegrityMismatch);
        }
        Ok(reader)
    }

    /// Stream a fully verified custody payload to a newly created regular file (`0600`)
    /// at `destination`, refusing to follow symlinks or overwrite existing files.
    ///
    /// When `allow_identical_existing` is `true` (used for content-addressed sidecar
    /// exports where multiple live records may share one SHA-256), an existing regular
    /// non-symlink file at `destination` is accepted only if its length and SHA-256
    /// match exactly; otherwise `AlreadyExists` fails closed.
    pub fn export_verified_to_file(
        &self,
        sha256: [u8; 32],
        byte_length: u64,
        destination: &Path,
        allow_identical_existing: bool,
        timeout: Duration,
        live: &dyn Fn() -> bool,
    ) -> Result<(), ReleaseAttachmentRefusal> {
        use std::os::unix::fs::OpenOptionsExt;

        let op = ArtifactOperation::new(HARD_MAX_CUSTODY_BYTES, timeout, live)
            .map_err(|err| map_storage_error(err, HARD_MAX_CUSTODY_BYTES))?;
        let mut reader = self.open_verified_reader(sha256, byte_length, &op)?;
        let raw_parent =
            destination
                .parent()
                .ok_or(ReleaseAttachmentRefusal::UnsafeCustodyPath(
                    "export destination must have a parent directory",
                ))?;
        let parent = if raw_parent.as_os_str().is_empty() {
            Path::new(".")
        } else {
            raw_parent
        };
        let _ = destination.file_name().and_then(|n| n.to_str()).ok_or(
            ReleaseAttachmentRefusal::UnsafeCustodyPath(
                "export destination must have a valid UTF-8 file name",
            ),
        )?;
        let seq = NEXT_EXPORT_STAGE.fetch_add(1, Ordering::Relaxed);
        let tmp_path = parent.join(format!(".fg-export-{}-{seq}.tmp", std::process::id()));
        let mut tmp_file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&tmp_path)
            .map_err(|err| ReleaseAttachmentRefusal::CustodyIo {
                operation: "create_export_stage",
                detail: err.to_string(),
            })?;
        let mut buf = vec![0_u8; 64 * 1024];
        let mut hasher = Sha256Hasher::new();
        let mut copied = 0_u64;
        loop {
            if !live() {
                drop(tmp_file);
                let _ = fs::remove_file(&tmp_path);
                return Err(ReleaseAttachmentRefusal::Cancelled);
            }
            let n = match reader.read(&mut buf) {
                Ok(0) => break,
                Ok(n) => n,
                Err(err) => {
                    drop(tmp_file);
                    let _ = fs::remove_file(&tmp_path);
                    return Err(ReleaseAttachmentRefusal::CustodyIo {
                        operation: "read_verified_export",
                        detail: err.to_string(),
                    });
                }
            };
            copied = copied.saturating_add(n as u64);
            DigestHasher::update(&mut hasher, &buf[..n]);
            if let Err(err) = tmp_file.write_all(&buf[..n]) {
                drop(tmp_file);
                let _ = fs::remove_file(&tmp_path);
                return Err(ReleaseAttachmentRefusal::CustodyIo {
                    operation: "write_export_stage",
                    detail: err.to_string(),
                });
            }
        }
        let observed = DigestHasher::finish(hasher);
        if copied != byte_length || observed != sha256 {
            drop(tmp_file);
            let _ = fs::remove_file(&tmp_path);
            return Err(ReleaseAttachmentRefusal::CustodyIntegrityMismatch);
        }
        if let Err(err) = tmp_file.sync_all() {
            drop(tmp_file);
            let _ = fs::remove_file(&tmp_path);
            return Err(ReleaseAttachmentRefusal::CustodyIo {
                operation: "sync_export_stage",
                detail: err.to_string(),
            });
        }
        drop(tmp_file);
        match fs::hard_link(&tmp_path, destination) {
            Ok(()) => {
                let _ = fs::remove_file(&tmp_path);
                crate::durable_fs::sync_dir_strict(
                    parent,
                    "export_release_attachment",
                    "release_attachment_custody",
                )
                .map_err(|err| ReleaseAttachmentRefusal::CustodyIo {
                    operation: "sync_export_parent",
                    detail: err.to_string(),
                })?;
                Ok(())
            }
            Err(err) if err.kind() == io::ErrorKind::AlreadyExists => {
                let _ = fs::remove_file(&tmp_path);
                if allow_identical_existing {
                    // Identical immutable content-addressed export file may already exist
                    // when two releases share the same asset SHA-256. Verify it matches.
                    verify_existing_regular_file(destination, sha256, byte_length)
                } else {
                    Err(ReleaseAttachmentRefusal::CustodyIo {
                        operation: "export_destination",
                        detail: "destination file already exists".to_owned(),
                    })
                }
            }
            Err(err) => {
                let _ = fs::remove_file(&tmp_path);
                Err(ReleaseAttachmentRefusal::CustodyIo {
                    operation: "link_export_file",
                    detail: err.to_string(),
                })
            }
        }
    }

    /// List physical `(artifact_id, on_disk_bytes)` entries in this trust domain for GC.
    pub fn list_entries(
        &self,
        max_entries: usize,
        timeout: Duration,
        live: &dyn Fn() -> bool,
    ) -> Result<Vec<(Digest, u64)>, ReleaseAttachmentRefusal> {
        let op = ArtifactOperation::new(HARD_MAX_CUSTODY_BYTES, timeout, live)
            .map_err(|err| map_storage_error(err, HARD_MAX_CUSTODY_BYTES))?;
        self.store
            .list_entries(max_entries, &op)
            .map_err(|err| map_storage_error(err, HARD_MAX_CUSTODY_BYTES))
    }

    /// Unlink one custody entry proven unretained against the authenticated head.
    pub fn delete_unretained(
        &self,
        artifact_id: &Digest,
        timeout: Duration,
        live: &dyn Fn() -> bool,
    ) -> Result<Option<u64>, ReleaseAttachmentRefusal> {
        let op = ArtifactOperation::new(HARD_MAX_CUSTODY_BYTES, timeout, live)
            .map_err(|err| map_storage_error(err, HARD_MAX_CUSTODY_BYTES))?;
        self.store
            .delete_unretained(artifact_id, &op)
            .map_err(|err| map_storage_error(err, HARD_MAX_CUSTODY_BYTES))
    }
}

#[cfg(unix)]
struct ObservingReader<'a, R> {
    inner: &'a mut R,
    hasher: Sha256Hasher,
    bytes_read: u64,
    ceiling: u64,
}

#[cfg(unix)]
impl<'a, R: Read> ObservingReader<'a, R> {
    const fn new(inner: &'a mut R, ceiling: u64) -> Self {
        Self {
            inner,
            hasher: Sha256Hasher::new(),
            bytes_read: 0,
            ceiling,
        }
    }

    fn finish_sha256(self) -> [u8; 32] {
        DigestHasher::finish(self.hasher)
    }
}

#[cfg(unix)]
impl<R: Read> Read for ObservingReader<'_, R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let n = self.inner.read(buf)?;
        if n > 0 {
            self.bytes_read = self.bytes_read.saturating_add(n as u64);
            DigestHasher::update(&mut self.hasher, &buf[..n]);
            if self.bytes_read > self.ceiling {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "custody payload ceiling exceeded",
                ));
            }
        }
        Ok(n)
    }
}

#[cfg(unix)]
fn map_storage_error(err: ArtifactStorageError, ceiling: u64) -> ReleaseAttachmentRefusal {
    match err {
        ArtifactStorageError::NotFound => ReleaseAttachmentRefusal::AssetNotFound,
        ArtifactStorageError::PayloadLimit => ReleaseAttachmentRefusal::PayloadCeilingExceeded {
            observed: ceiling.saturating_add(1),
            ceiling,
        },
        ArtifactStorageError::Cancelled => ReleaseAttachmentRefusal::Cancelled,
        ArtifactStorageError::Deadline => ReleaseAttachmentRefusal::DeadlineExceeded,
        ArtifactStorageError::UnsafePath => {
            ReleaseAttachmentRefusal::UnsafeCustodyPath("unsafe custody path or permissions")
        }
        ArtifactStorageError::PayloadMismatch
        | ArtifactStorageError::IdentityMismatch
        | ArtifactStorageError::ScopeMismatch
        | ArtifactStorageError::InvalidEncoding
        | ArtifactStorageError::InvalidIdentity => {
            ReleaseAttachmentRefusal::CustodyIntegrityMismatch
        }
        ArtifactStorageError::Io { operation, kind } => ReleaseAttachmentRefusal::CustodyIo {
            operation,
            detail: format!("{kind:?}"),
        },
        ArtifactStorageError::PublicationUncertain { operation } => {
            ReleaseAttachmentRefusal::CustodyIo {
                operation,
                detail: "custody publication outcome uncertain".to_owned(),
            }
        }
        ArtifactStorageError::InvalidInput(msg) => {
            ReleaseAttachmentRefusal::InvalidRequest(msg.to_owned())
        }
        ArtifactStorageError::Artifact(refusal) => ReleaseAttachmentRefusal::InvalidRequest(
            format!("artifact identity refused: {refusal:?}"),
        ),
        ArtifactStorageError::DestinationExists => ReleaseAttachmentRefusal::CustodyIo {
            operation: "export_destination",
            detail: "destination already exists".to_owned(),
        },
    }
}

/// Open a regular non-symlink file and verify its exact length and SHA-256.
pub fn verify_existing_regular_file(
    path: &Path,
    expected_sha256: [u8; 32],
    expected_length: u64,
) -> Result<(), ReleaseAttachmentRefusal> {
    let mut file = open_regular_file_nofollow(path)?;
    let meta = file
        .metadata()
        .map_err(|err| ReleaseAttachmentRefusal::CustodyIo {
            operation: "stat_regular_file",
            detail: err.to_string(),
        })?;
    if !meta.is_file() {
        return Err(ReleaseAttachmentRefusal::UnsafeCustodyPath(
            "expected a regular non-symlink file",
        ));
    }
    let observed_len = meta.len();
    if observed_len != expected_length {
        return Err(ReleaseAttachmentRefusal::LengthMismatch {
            declared: expected_length,
            observed: observed_len,
        });
    }
    let mut hasher = Sha256Hasher::new();
    let mut buf = vec![0_u8; 64 * 1024];
    let mut total = 0_u64;
    loop {
        let n = file
            .read(&mut buf)
            .map_err(|err| ReleaseAttachmentRefusal::CustodyIo {
                operation: "hash_regular_file",
                detail: err.to_string(),
            })?;
        if n == 0 {
            break;
        }
        total = total.saturating_add(n as u64);
        DigestHasher::update(&mut hasher, &buf[..n]);
    }
    if total != expected_length {
        return Err(ReleaseAttachmentRefusal::LengthMismatch {
            declared: expected_length,
            observed: total,
        });
    }
    let observed_sha256 = DigestHasher::finish(hasher);
    if observed_sha256 != expected_sha256 {
        return Err(ReleaseAttachmentRefusal::DigestMismatch {
            declared: expected_sha256,
            observed: observed_sha256,
        });
    }
    Ok(())
}

/// Open a regular non-symlink file using `O_NOFOLLOW | O_NONBLOCK` on Unix.
pub fn open_regular_file_nofollow(path: &Path) -> Result<File, ReleaseAttachmentRefusal> {
    #[cfg(unix)]
    {
        use rustix::fs::{Mode, OFlags, open};
        let owned_fd = open(
            path,
            OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .map_err(|err| {
            let io_err: io::Error = err.into();
            if io_err.kind() == io::ErrorKind::NotFound {
                ReleaseAttachmentRefusal::AssetNotFound
            } else if err == rustix::io::Errno::LOOP {
                ReleaseAttachmentRefusal::UnsafeCustodyPath("refusing symlink payload file")
            } else {
                ReleaseAttachmentRefusal::CustodyIo {
                    operation: "open_regular_file",
                    detail: io_err.to_string(),
                }
            }
        })?;
        let file = File::from(owned_fd);
        let meta = file
            .metadata()
            .map_err(|err| ReleaseAttachmentRefusal::CustodyIo {
                operation: "fstat_regular_file",
                detail: err.to_string(),
            })?;
        if !meta.is_file() {
            return Err(ReleaseAttachmentRefusal::UnsafeCustodyPath(
                "payload source must be a regular file (not FIFO, directory, or device)",
            ));
        }
        Ok(file)
    }
    #[cfg(not(unix))]
    {
        let meta = fs::symlink_metadata(path).map_err(|err| {
            if err.kind() == io::ErrorKind::NotFound {
                ReleaseAttachmentRefusal::AssetNotFound
            } else {
                ReleaseAttachmentRefusal::CustodyIo {
                    operation: "stat_regular_file",
                    detail: err.to_string(),
                }
            }
        })?;
        if meta.file_type().is_symlink() || !meta.is_file() {
            return Err(ReleaseAttachmentRefusal::UnsafeCustodyPath(
                "payload source must be a regular non-symlink file",
            ));
        }
        File::open(path).map_err(|err| ReleaseAttachmentRefusal::CustodyIo {
            operation: "open_regular_file",
            detail: err.to_string(),
        })
    }
}

#[cfg(all(test, unix))]
mod durability_tests {
    use super::*;
    use std::io::Cursor;
    use std::sync::atomic::{AtomicU64, Ordering};

    #[test]
    fn release_attachment_dir_sync_failure_refuses_and_retry_completes_with_single_copy() {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let root = std::env::temp_dir().join(format!(
            "fg-release-custody-sync-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir_all(&root).unwrap();
        let tenant = TenantId::from_bytes([0x11; 16]);
        let repo = RepositoryId::from_bytes([0x22; 16]);
        let inc = RepositoryIncarnationId::from_bytes([0x33; 16]);

        // AC 1: Injected folder sync failure during custody root creation refuses cleanly.
        {
            let _fail = crate::durable_fs::ScopedDirSyncFailure::fail_next(1);
            let err = ReleaseAttachmentCustody::open(&root, tenant, repo, inc)
                .expect_err("injected folder sync failure must refuse custody root creation");
            assert!(matches!(err, ReleaseAttachmentRefusal::CustodyIo { .. }));
        }

        // Permitted twin: custody opens cleanly once folder sync works.
        let custody = ReleaseAttachmentCustody::open(&root, tenant, repo, inc).unwrap();
        let payload = b"release-binary-bytes-v1";
        let stored = custody
            .ingest_reader(
                &mut Cursor::new(payload),
                1024,
                Duration::from_secs(5),
                &|| true,
            )
            .unwrap();

        // AC 1 + AC 2 + AC 4: Export with injected folder sync failure refuses; retry with
        // allow_identical_existing completes cleanly leaving complete verified bytes and 1 file.
        let export_dir = root.join("exports");
        fs::create_dir_all(&export_dir).unwrap();
        let export_path = export_dir.join("artifact.bin");
        {
            let _fail = crate::durable_fs::ScopedDirSyncFailure::fail_next(1);
            let err = custody
                .export_to_new_file(
                    &stored.artifact_id,
                    stored.sha256,
                    stored.byte_length,
                    &export_path,
                    true,
                    Duration::from_secs(5),
                    &|| true,
                )
                .expect_err("injected folder sync failure must refuse release export");
            assert!(matches!(err, ReleaseAttachmentRefusal::CustodyIo { .. }));
        }
        // Crash/reopen check (AC 4): reopen custody and verify export retry completes with exact bytes.
        let reopened = ReleaseAttachmentCustody::open(&root, tenant, repo, inc).unwrap();
        reopened
            .export_to_new_file(
                &stored.artifact_id,
                stored.sha256,
                stored.byte_length,
                &export_path,
                true,
                Duration::from_secs(5),
                &|| true,
            )
            .expect("retry after dir-sync failure must succeed");
        assert_eq!(fs::read(&export_path).unwrap(), payload);
        assert_eq!(
            fs::read_dir(&export_dir)
                .unwrap()
                .filter_map(Result::ok)
                .count(),
            1
        );
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn release_attachment_crash_between_rename_and_dir_sync_child_helper() {
        let Some(root_os) = std::env::var_os("FGIT_TEST_RELEASE_CRASH_ROOT") else {
            return;
        };
        let root = PathBuf::from(root_os);
        let tenant = TenantId::from_bytes([0x11; 16]);
        let repo = RepositoryId::from_bytes([0x22; 16]);
        let inc = RepositoryIncarnationId::from_bytes([0x33; 16]);
        let custody = ReleaseAttachmentCustody::open(&root, tenant, repo, inc).unwrap();
        let payload = b"release-binary-new-v2";
        let stored = custody
            .ingest_reader(
                &mut Cursor::new(payload),
                1024,
                Duration::from_secs(5),
                &|| true,
            )
            .unwrap();
        let export_path = root.join("exports").join("artifact.bin");
        let _ = custody.export_to_new_file(
            &stored.artifact_id,
            stored.sha256,
            stored.byte_length,
            &export_path,
            true,
            Duration::from_secs(5),
            &|| true,
        );
    }

    #[test]
    fn release_attachment_process_kill_between_rename_and_dir_sync_reopens_complete_state() {
        use std::process::Command;
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let root = std::env::temp_dir().join(format!(
            "fg-release-crash-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        let export_dir = root.join("exports");
        fs::create_dir_all(&export_dir).unwrap();
        let tenant = TenantId::from_bytes([0x11; 16]);
        let repo = RepositoryId::from_bytes([0x22; 16]);
        let inc = RepositoryIncarnationId::from_bytes([0x33; 16]);
        let _custody = ReleaseAttachmentCustody::open(&root, tenant, repo, inc).unwrap();
        let export_path = export_dir.join("artifact.bin");

        let status = Command::new(std::env::current_exe().unwrap())
            .arg("release_attachment_crash_between_rename_and_dir_sync_child_helper")
            .arg("--nocapture")
            .env("FGIT_TEST_RELEASE_CRASH_ROOT", &root)
            .env(
                crate::durable_fs::CRASH_BEFORE_DIR_SYNC_ENV,
                "export_release_attachment",
            )
            .status()
            .unwrap();
        assert!(
            !status.success(),
            "child process must terminate abruptly between release export rename and folder sync"
        );

        let expected = b"release-binary-new-v2";
        let reopened = ReleaseAttachmentCustody::open(&root, tenant, repo, inc).unwrap();
        if export_path.exists() {
            assert_eq!(
                fs::read(&export_path).unwrap(),
                expected,
                "if visible after crash, release attachment must have complete new bytes"
            );
        }
        // Retry completes cleanly and leaves exact bytes and a single file.
        let stored = reopened
            .ingest_reader(
                &mut Cursor::new(expected),
                1024,
                Duration::from_secs(5),
                &|| true,
            )
            .unwrap();
        reopened
            .export_to_new_file(
                &stored.artifact_id,
                stored.sha256,
                stored.byte_length,
                &export_path,
                true,
                Duration::from_secs(5),
                &|| true,
            )
            .expect("retry after process crash must complete cleanly");
        assert_eq!(fs::read(&export_path).unwrap(), expected);
        assert_eq!(
            fs::read_dir(&export_dir)
                .unwrap()
                .filter_map(Result::ok)
                .count(),
            1
        );
        let _ = fs::remove_dir_all(&root);
    }
}
