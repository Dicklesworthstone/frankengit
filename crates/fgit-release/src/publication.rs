//! Channel-enforced split offline signing, gate-receipt validation, and
//! resumable root-last publication with post-publish download reconciliation
//! (`frankengit-release-publish-and-install-4x9ar`).
//!
//! # Invariants enforced
//!
//! 1. **Channel is a build input, never a signing afterthought.** A `rehearsal`
//!    bundle MUST mark its primary binary asset with `NOT-A-RELEASE` and MUST
//!    be signed only with a [`SigningKeyRole::RehearsalTestKey`]. A `release`
//!    bundle MUST NOT contain `NOT-A-RELEASE` and MUST be signed only with a
//!    [`SigningKeyRole::ProductionReleaseKey`]. Cross-channel offers fail closed.
//! 2. **Gate receipt binding.** Publication requires a green [`GateReceipt`]
//!    whose `source_commit` AND `channel` match the manifest exactly: a red,
//!    absent, wrong-commit, or rehearsal-channel gate receipt is refused for a
//!    release build.
//! 3. **Notes freshness (AC 7).** Publication fails closed if any open P0 or P1
//!    bug opened after `RELEASE_NOTES.md` was generated.
//! 4. **Resumable root-last upload + download reconciliation (AC 3).** Every
//!    declared asset is uploaded before the signed manifest root; an upload
//!    interrupted at any asset resumes without rebuilding and without ever
//!    exposing a partial release manifest. After root upload, every declared
//!    asset and the manifest are downloaded back and verified byte-for-byte.

use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, OpenOptions};
use std::io::Write as _;
use std::path::{Component, Path, PathBuf};

use fgit_crypto::{
    DetachedSignature, IdentityDomain, KeyEpoch, KeyPurpose, PUBLIC_KEY_BYTES, PackageRelease,
    SIGNATURE_BYTES, SecretKey, VerifyingKey, sha256_digest,
};
use fgit_types::native::GitOid;

use crate::notes::{KnownLimitBug, verify_notes_fresh};
use crate::{
    RELEASE_MANIFEST_SCHEMA, ReleaseManifest, ReleaseRefusal, SignedReleaseManifest, hex,
    reconcile_mirror,
};

const DETACHED_SIG_WIRE_DOMAIN: &[u8] = b"frankengit/release-detached-sig/v1\0";
/// Canonical root manifest filename written LAST to a publication store.
pub const DEFAULT_MANIFEST_FILENAME: &str = "manifest.signed";
/// Required marker substring in rehearsal primary binary asset paths.
pub const REHEARSAL_ASSET_MARKER: &str = "NOT-A-RELEASE";

/// Build/publication channel. Selected at build time (`FG_RELEASE_CHANNEL`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ReleaseChannel {
    Rehearsal,
    Release,
}

impl ReleaseChannel {
    /// Parses `"rehearsal"` or `"release"`.
    ///
    /// # Errors
    ///
    /// Returns [`ReleaseRefusal::ChannelPolicyViolation`] for any other label.
    pub fn parse(raw: &str) -> Result<Self, ReleaseRefusal> {
        match raw {
            "rehearsal" => Ok(Self::Rehearsal),
            "release" => Ok(Self::Release),
            _ => Err(ReleaseRefusal::ChannelPolicyViolation {
                detail: format!(
                    "unknown release channel {raw:?}: expected `rehearsal` or `release`"
                ),
            }),
        }
    }

    /// Canonical lowercase label.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Rehearsal => "rehearsal",
            Self::Release => "release",
        }
    }

    /// Whether this channel is a non-release rehearsal build.
    #[must_use]
    pub const fn is_rehearsal(self) -> bool {
        matches!(self, Self::Rehearsal)
    }
}

/// Trust role of the signing/verifying key supplied by the caller.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum SigningKeyRole {
    RehearsalTestKey,
    ProductionReleaseKey,
}

impl SigningKeyRole {
    /// Parses `"rehearsal"` or `"release"`.
    ///
    /// # Errors
    ///
    /// Returns [`ReleaseRefusal::ChannelPolicyViolation`] for any other label.
    pub fn parse(raw: &str) -> Result<Self, ReleaseRefusal> {
        match raw {
            "rehearsal" => Ok(Self::RehearsalTestKey),
            "release" => Ok(Self::ProductionReleaseKey),
            _ => Err(ReleaseRefusal::ChannelPolicyViolation {
                detail: format!(
                    "unknown signing key role {raw:?}: expected `rehearsal` or `release`"
                ),
            }),
        }
    }

    /// Canonical label.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::RehearsalTestKey => "rehearsal",
            Self::ProductionReleaseKey => "release",
        }
    }
}

/// Validates that a bundle's declared channel, signing key role, and declared
/// asset filenames agree without cross-channel leakage.
///
/// # Errors
///
/// Returns [`ReleaseRefusal::ChannelPolicyViolation`] if:
/// - a `rehearsal` bundle is paired with `ProductionReleaseKey`,
/// - a `release` bundle is paired with `RehearsalTestKey`,
/// - a `rehearsal` bundle omits `NOT-A-RELEASE` from its assets, or
/// - a `release` bundle contains a `NOT-A-RELEASE` asset.
pub fn validate_channel_contract(
    manifest: &ReleaseManifest,
    channel: ReleaseChannel,
    key_role: SigningKeyRole,
) -> Result<(), ReleaseRefusal> {
    match (channel, key_role) {
        (ReleaseChannel::Rehearsal, SigningKeyRole::RehearsalTestKey)
        | (ReleaseChannel::Release, SigningKeyRole::ProductionReleaseKey) => {}
        (ReleaseChannel::Rehearsal, SigningKeyRole::ProductionReleaseKey) => {
            return Err(ReleaseRefusal::ChannelPolicyViolation {
                detail: "refusing to pair a rehearsal build with the production release key"
                    .to_owned(),
            });
        }
        (ReleaseChannel::Release, SigningKeyRole::RehearsalTestKey) => {
            return Err(ReleaseRefusal::ChannelPolicyViolation {
                detail: "refusing to accept a test/rehearsal-signed bundle as a production release"
                    .to_owned(),
            });
        }
    }
    let has_rehearsal_marker = manifest
        .assets()
        .iter()
        .any(|asset| asset.path().contains(REHEARSAL_ASSET_MARKER));
    match channel {
        ReleaseChannel::Rehearsal if !has_rehearsal_marker => {
            Err(ReleaseRefusal::ChannelPolicyViolation {
                detail: format!(
                    "rehearsal bundle must include {REHEARSAL_ASSET_MARKER:?} in its primary artifact filename"
                ),
            })
        }
        ReleaseChannel::Release if has_rehearsal_marker => {
            Err(ReleaseRefusal::ChannelPolicyViolation {
                detail: format!(
                    "release bundle must not contain {REHEARSAL_ASSET_MARKER:?} artifacts"
                ),
            })
        }
        _ => Ok(()),
    }
}

/// Gate receipt produced by the single-node release profile lane for one exact
/// commit and build channel.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GateReceipt {
    pub source_commit: GitOid,
    pub channel: ReleaseChannel,
    pub passed: bool,
    pub required_suites: u32,
    pub passed_suites: u32,
    pub failed_suites: u32,
    pub skipped_suites: u32,
    pub unsupported_suites: u32,
}

impl GateReceipt {
    /// Validates that this gate receipt is green and bound to the exact
    /// manifest commit and channel.
    ///
    /// # Errors
    ///
    /// Returns [`ReleaseRefusal::GateReceiptInvalid`] if the receipt is red,
    /// incomplete, skipped/unsupported, for a different commit, or from a
    /// rehearsal build offered for a release build.
    pub fn validate_for(
        &self,
        manifest: &ReleaseManifest,
        expected_channel: ReleaseChannel,
    ) -> Result<(), ReleaseRefusal> {
        if self.source_commit != manifest.attempt().source_commit() {
            return Err(ReleaseRefusal::GateReceiptInvalid {
                reason: format!(
                    "gate receipt commit {} does not match manifest commit {}",
                    self.source_commit,
                    manifest.attempt().source_commit()
                ),
            });
        }
        if self.channel != expected_channel {
            return Err(ReleaseRefusal::GateReceiptInvalid {
                reason: format!(
                    "gate receipt channel {:?} does not match bundle channel {:?}; a rehearsal gate receipt never counts for a release build",
                    self.channel.as_str(),
                    expected_channel.as_str()
                ),
            });
        }
        if !self.passed
            || self.required_suites == 0
            || self.passed_suites != self.required_suites
            || self.failed_suites != 0
            || self.skipped_suites != 0
            || self.unsupported_suites != 0
        {
            return Err(ReleaseRefusal::GateReceiptInvalid {
                reason: format!(
                    "gate receipt is not completely green (passed={}, required={}, passed_suites={}, failed={}, skipped={}, unsupported={})",
                    self.passed,
                    self.required_suites,
                    self.passed_suites,
                    self.failed_suites,
                    self.skipped_suites,
                    self.unsupported_suites
                ),
            });
        }
        Ok(())
    }
}

/// Prepared unsigned manifest body ready to move to an offline owner machine
/// for split signing (`frankengit-release-publish-and-install-4x9ar` deliverable 2).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PreparedSigningBody {
    manifest: ReleaseManifest,
    channel: ReleaseChannel,
    canonical_body: Vec<u8>,
    body_sha256: [u8; 32],
}

impl PreparedSigningBody {
    /// Builds the exact canonical bytes to be signed offline.
    ///
    /// # Errors
    ///
    /// Returns a [`ReleaseRefusal`] if `manifest` fails validation or violates
    /// the channel filename invariant.
    pub fn prepare(
        manifest: ReleaseManifest,
        channel: ReleaseChannel,
    ) -> Result<Self, ReleaseRefusal> {
        manifest.validate()?;
        let expected_role = match channel {
            ReleaseChannel::Rehearsal => SigningKeyRole::RehearsalTestKey,
            ReleaseChannel::Release => SigningKeyRole::ProductionReleaseKey,
        };
        validate_channel_contract(&manifest, channel, expected_role)?;
        let canonical_body = manifest.canonical_body();
        let body_sha256 = sha256_digest(&canonical_body);
        Ok(Self {
            manifest,
            channel,
            canonical_body,
            body_sha256,
        })
    }

    /// Underlying unsigned manifest contract.
    #[must_use]
    pub const fn manifest(&self) -> &ReleaseManifest {
        &self.manifest
    }

    /// Build channel associated with this body.
    #[must_use]
    pub const fn channel(&self) -> ReleaseChannel {
        self.channel
    }

    /// Exact canonical bytes to transport to the offline signing host.
    #[must_use]
    pub fn canonical_body(&self) -> &[u8] {
        &self.canonical_body
    }

    /// SHA-256 digest of [`Self::canonical_body`].
    #[must_use]
    pub const fn body_sha256(&self) -> [u8; 32] {
        self.body_sha256
    }
}

/// Signs exact canonical manifest body bytes on an offline signing machine and
/// returns the canonical detached-signature bytes (`manifest.sig.bin`).
#[must_use]
pub fn sign_prepared_body_offline(
    canonical_body: &[u8],
    key: &SecretKey<PackageRelease>,
) -> Vec<u8> {
    let signature = key.sign(
        IdentityDomain::ReleaseAsset,
        RELEASE_MANIFEST_SCHEMA,
        canonical_body,
    );
    encode_detached_signature(&signature)
}

/// Encodes one [`DetachedSignature`] into its canonical wire representation
/// for offline split-signing transfer.
#[must_use]
pub fn encode_detached_signature(signature: &DetachedSignature) -> Vec<u8> {
    let mut out = Vec::with_capacity(
        DETACHED_SIG_WIRE_DOMAIN.len()
            + 2
            + 2
            + 4
            + signature.key_commitment().len()
            + PUBLIC_KEY_BYTES
            + SIGNATURE_BYTES,
    );
    out.extend_from_slice(DETACHED_SIG_WIRE_DOMAIN);
    out.extend_from_slice(&signature.scheme().to_be_bytes());
    out.extend_from_slice(&signature.purpose().code_point().to_be_bytes());
    out.extend_from_slice(&signature.epoch().get().to_be_bytes());
    out.extend_from_slice(signature.key_commitment());
    out.extend_from_slice(signature.declared_verifying_key().as_bytes());
    out.extend_from_slice(signature.signature());
    out
}

/// Parses canonical detached-signature bytes created by
/// [`sign_prepared_body_offline`].
///
/// # Errors
///
/// Returns [`ReleaseRefusal::ManifestEncodingInvalid`] if framing, domain,
/// purpose, or key epoch is invalid.
pub fn decode_detached_signature(bytes: &[u8]) -> Result<DetachedSignature, ReleaseRefusal> {
    let expected_len =
        DETACHED_SIG_WIRE_DOMAIN.len() + 2 + 2 + 4 + 32 + PUBLIC_KEY_BYTES + SIGNATURE_BYTES;
    if bytes.len() != expected_len {
        return Err(ReleaseRefusal::ManifestEncodingInvalid {
            reason: "detached signature length mismatch",
        });
    }
    let mut pos = 0;
    if &bytes[pos..pos + DETACHED_SIG_WIRE_DOMAIN.len()] != DETACHED_SIG_WIRE_DOMAIN {
        return Err(ReleaseRefusal::ManifestEncodingInvalid {
            reason: "detached signature domain mismatch",
        });
    }
    pos += DETACHED_SIG_WIRE_DOMAIN.len();
    let scheme = u16::from_be_bytes([bytes[pos], bytes[pos + 1]]);
    pos += 2;
    let purpose_code = u16::from_be_bytes([bytes[pos], bytes[pos + 1]]);
    pos += 2;
    let purpose = KeyPurpose::from_code_point(purpose_code).ok_or(
        ReleaseRefusal::ManifestEncodingInvalid {
            reason: "detached signature key purpose unallocated",
        },
    )?;
    let epoch_raw =
        u32::from_be_bytes([bytes[pos], bytes[pos + 1], bytes[pos + 2], bytes[pos + 3]]);
    pos += 4;
    let epoch = KeyEpoch::new(epoch_raw).ok_or(ReleaseRefusal::ManifestEncodingInvalid {
        reason: "detached signature key epoch zero",
    })?;
    let mut key_commitment = [0_u8; 32];
    key_commitment.copy_from_slice(&bytes[pos..pos + 32]);
    pos += 32;
    let mut verifying_key = [0_u8; PUBLIC_KEY_BYTES];
    verifying_key.copy_from_slice(&bytes[pos..pos + PUBLIC_KEY_BYTES]);
    pos += PUBLIC_KEY_BYTES;
    let mut sig = [0_u8; SIGNATURE_BYTES];
    sig.copy_from_slice(&bytes[pos..pos + SIGNATURE_BYTES]);

    DetachedSignature::from_wire(scheme, purpose, epoch, key_commitment, &verifying_key, &sig)
        .map_err(|_| ReleaseRefusal::ManifestEncodingInvalid {
            reason: "detached signature envelope invalid",
        })
}

/// Assembles a split-signed manifest from its prepared unsigned contract and
/// offline detached signature bytes, verifying channel policy and the signature
/// against an independently trusted verifying key.
///
/// # Errors
///
/// Refuses on channel/key-role mismatch, malformed signature bytes, wrong key
/// purpose, or signature verification failure.
pub fn assemble_signed_manifest(
    manifest: ReleaseManifest,
    detached_sig_bytes: &[u8],
    trusted_key: &VerifyingKey,
    channel: ReleaseChannel,
    key_role: SigningKeyRole,
) -> Result<SignedReleaseManifest, ReleaseRefusal> {
    manifest.validate()?;
    validate_channel_contract(&manifest, channel, key_role)?;
    let signature = decode_detached_signature(detached_sig_bytes)?;
    let signed = SignedReleaseManifest::from_parts(manifest, signature);
    signed.verify(trusted_key)?;
    Ok(signed)
}

/// Destination store abstraction for resumable root-last publication.
pub trait PublicationStore {
    /// Lists all non-manifest asset files currently stored and their SHA-256
    /// digests.
    ///
    /// # Errors
    ///
    /// Returns [`ReleaseRefusal::PublicationTransportFailed`] on store I/O error.
    fn list_assets(
        &self,
        manifest_name: &str,
    ) -> Result<BTreeMap<String, [u8; 32]>, ReleaseRefusal>;

    /// Uploads one declared asset atomically.
    ///
    /// # Errors
    ///
    /// Returns [`ReleaseRefusal::PublicationTransportFailed`] on store I/O error.
    fn upload_asset(&mut self, logical_path: &str, bytes: &[u8]) -> Result<(), ReleaseRefusal>;

    /// Uploads the signed root manifest atomically (must be invoked LAST).
    ///
    /// # Errors
    ///
    /// Returns [`ReleaseRefusal::PublicationTransportFailed`] on store I/O error.
    fn upload_manifest_root(
        &mut self,
        manifest_name: &str,
        bytes: &[u8],
    ) -> Result<(), ReleaseRefusal>;

    /// Downloads one published asset back from the store for verification.
    ///
    /// # Errors
    ///
    /// Returns [`ReleaseRefusal::PublicationTransportFailed`] on store I/O error.
    fn download_asset(&self, logical_path: &str) -> Result<Vec<u8>, ReleaseRefusal>;

    /// Downloads the published root manifest back from the store, if present.
    ///
    /// # Errors
    ///
    /// Returns [`ReleaseRefusal::PublicationTransportFailed`] on store I/O error.
    fn download_manifest_root(
        &self,
        manifest_name: &str,
    ) -> Result<Option<Vec<u8>>, ReleaseRefusal>;
}

fn validate_relative_logical_path(logical_path: &str) -> Result<&Path, ReleaseRefusal> {
    let path = Path::new(logical_path);
    if logical_path.is_empty() || path.is_absolute() {
        return Err(ReleaseRefusal::PublicationTransportFailed {
            operation: "validate_asset_path",
            detail: format!("asset path {logical_path:?} must be relative and non-empty"),
        });
    }
    for comp in path.components() {
        if !matches!(comp, Component::Normal(_)) {
            return Err(ReleaseRefusal::PublicationTransportFailed {
                operation: "validate_asset_path",
                detail: format!("asset path {logical_path:?} contains non-normal component"),
            });
        }
    }
    Ok(path)
}

fn write_file_atomic_synced(dest: &Path, bytes: &[u8]) -> Result<(), ReleaseRefusal> {
    if let Some(parent) = dest.parent() {
        fs::create_dir_all(parent).map_err(|error| ReleaseRefusal::PublicationTransportFailed {
            operation: "create_parent_dir",
            detail: format!("{}: {error}", parent.display()),
        })?;
    }
    let tmp = dest.with_extension("tmp.publishing");
    {
        let mut file = OpenOptions::new()
            .create(true)
            .truncate(true)
            .write(true)
            .open(&tmp)
            .map_err(|error| ReleaseRefusal::PublicationTransportFailed {
                operation: "open_temp_file",
                detail: format!("{}: {error}", tmp.display()),
            })?;
        file.write_all(bytes)
            .map_err(|error| ReleaseRefusal::PublicationTransportFailed {
                operation: "write_temp_file",
                detail: format!("{}: {error}", tmp.display()),
            })?;
        file.sync_all()
            .map_err(|error| ReleaseRefusal::PublicationTransportFailed {
                operation: "sync_temp_file",
                detail: format!("{}: {error}", tmp.display()),
            })?;
    }
    fs::rename(&tmp, dest).map_err(|error| ReleaseRefusal::PublicationTransportFailed {
        operation: "rename_atomic",
        detail: format!("{} -> {}: {error}", tmp.display(), dest.display()),
    })
}

/// Real atomic filesystem publication store (local mirror or staged HTTP root).
#[derive(Clone, Debug)]
pub struct DirectoryPublicationStore {
    root: PathBuf,
}

impl DirectoryPublicationStore {
    /// Creates a directory-backed publication store rooted at `root`.
    #[must_use]
    pub fn new(root: impl Into<PathBuf>) -> Self {
        Self { root: root.into() }
    }

    /// Root directory of this publication store.
    #[must_use]
    pub fn root(&self) -> &Path {
        &self.root
    }

    fn walk_assets(
        base: &Path,
        dir: &Path,
        manifest_name: &str,
        out: &mut BTreeMap<String, [u8; 32]>,
    ) -> Result<(), ReleaseRefusal> {
        if !dir.exists() {
            return Ok(());
        }
        let entries =
            fs::read_dir(dir).map_err(|error| ReleaseRefusal::PublicationTransportFailed {
                operation: "read_dir",
                detail: format!("{}: {error}", dir.display()),
            })?;
        for entry in entries {
            let entry = entry.map_err(|error| ReleaseRefusal::PublicationTransportFailed {
                operation: "read_dir_entry",
                detail: error.to_string(),
            })?;
            let path = entry.path();
            let file_type =
                entry
                    .file_type()
                    .map_err(|error| ReleaseRefusal::PublicationTransportFailed {
                        operation: "file_type",
                        detail: format!("{}: {error}", path.display()),
                    })?;
            if file_type.is_dir() {
                Self::walk_assets(base, &path, manifest_name, out)?;
            } else if file_type.is_file() {
                let rel = path.strip_prefix(base).map_err(|error| {
                    ReleaseRefusal::PublicationTransportFailed {
                        operation: "strip_prefix",
                        detail: error.to_string(),
                    }
                })?;
                let rel_str = rel.to_string_lossy().replace('\\', "/");
                if rel_str == manifest_name || rel_str.ends_with(".tmp.publishing") {
                    continue;
                }
                let data = fs::read(&path).map_err(|error| {
                    ReleaseRefusal::PublicationTransportFailed {
                        operation: "read_asset",
                        detail: format!("{}: {error}", path.display()),
                    }
                })?;
                out.insert(rel_str, sha256_digest(&data));
            }
        }
        Ok(())
    }
}

impl PublicationStore for DirectoryPublicationStore {
    fn list_assets(
        &self,
        manifest_name: &str,
    ) -> Result<BTreeMap<String, [u8; 32]>, ReleaseRefusal> {
        let mut out = BTreeMap::new();
        Self::walk_assets(&self.root, &self.root, manifest_name, &mut out)?;
        Ok(out)
    }

    fn upload_asset(&mut self, logical_path: &str, bytes: &[u8]) -> Result<(), ReleaseRefusal> {
        let rel = validate_relative_logical_path(logical_path)?;
        write_file_atomic_synced(&self.root.join(rel), bytes)
    }

    fn upload_manifest_root(
        &mut self,
        manifest_name: &str,
        bytes: &[u8],
    ) -> Result<(), ReleaseRefusal> {
        let rel = validate_relative_logical_path(manifest_name)?;
        write_file_atomic_synced(&self.root.join(rel), bytes)
    }

    fn download_asset(&self, logical_path: &str) -> Result<Vec<u8>, ReleaseRefusal> {
        let rel = validate_relative_logical_path(logical_path)?;
        let path = self.root.join(rel);
        fs::read(&path).map_err(|error| ReleaseRefusal::PublicationTransportFailed {
            operation: "download_asset",
            detail: format!("{}: {error}", path.display()),
        })
    }

    fn download_manifest_root(
        &self,
        manifest_name: &str,
    ) -> Result<Option<Vec<u8>>, ReleaseRefusal> {
        let rel = validate_relative_logical_path(manifest_name)?;
        let path = self.root.join(rel);
        if !path.exists() {
            return Ok(None);
        }
        fs::read(&path)
            .map(Some)
            .map_err(|error| ReleaseRefusal::PublicationTransportFailed {
                operation: "download_manifest_root",
                detail: format!("{}: {error}", path.display()),
            })
    }
}

/// Receipt emitted after a root-last publication and full download
/// reconciliation succeed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PublishReport {
    pub channel: ReleaseChannel,
    pub uploaded_assets: Vec<String>,
    pub resumed_assets: Vec<String>,
    pub manifest_name: String,
    pub manifest_sha256: [u8; 32],
    pub verified_asset_count: usize,
}

/// All explicit preconditions required to publish a verified release bundle.
pub struct PublishInputs<'a> {
    pub signed: &'a SignedReleaseManifest,
    pub trusted_key: &'a VerifyingKey,
    pub channel: ReleaseChannel,
    pub key_role: SigningKeyRole,
    pub gate_receipt: Option<&'a GateReceipt>,
    pub notes_recorded_bug_ids: &'a BTreeSet<String>,
    pub current_open_bugs: &'a [KnownLimitBug],
    pub local_assets: &'a BTreeMap<String, Vec<u8>>,
    pub manifest_name: &'a str,
}

/// Publishes a verified, channel-checked, gate-checked, notes-fresh release
/// bundle into `store` in strict root-last order, resuming already-uploaded
/// identical assets, and then downloads EVERY asset and the root manifest back
/// to verify signatures and digests end-to-end.
///
/// # Errors
///
/// Refuses without writing the manifest root on any precondition failure,
/// local asset tampering/missing/extra asset, remote undeclared extra asset,
/// transport interruption, or post-upload download verification mismatch.
pub fn publish_verified_release<S: PublicationStore>(
    inputs: &PublishInputs<'_>,
    store: &mut S,
) -> Result<PublishReport, ReleaseRefusal> {
    // 1. Cryptographic signature, asset coverage, and channel/key-role binding.
    inputs.signed.verify(inputs.trusted_key)?;
    validate_channel_contract(inputs.signed.manifest(), inputs.channel, inputs.key_role)?;

    // 2. Green gate receipt bound to exact commit and channel.
    let gate = inputs
        .gate_receipt
        .ok_or_else(|| ReleaseRefusal::GateReceiptInvalid {
            reason: "gate receipt is absent; publication requires a green gate receipt for this commit and channel".to_owned(),
        })?;
    gate.validate_for(inputs.signed.manifest(), inputs.channel)?;

    // 3. Release notes freshness against current open P0/P1 bugs (AC 7).
    verify_notes_fresh(inputs.notes_recorded_bug_ids, inputs.current_open_bugs)?;

    // 4. Verify local staged assets match the signed manifest exactly (no missing,
    //    no extra, no altered byte) before uploading anything.
    let local_digests: BTreeMap<String, [u8; 32]> = inputs
        .local_assets
        .iter()
        .map(|(path, bytes)| (path.clone(), sha256_digest(bytes)))
        .collect();
    reconcile_mirror(inputs.signed.manifest(), &local_digests)?;

    // 5. Inspect destination store to support resumable upload and reject any
    //    undeclared remote asset before publishing the root.
    let declared_paths: BTreeSet<&str> = inputs
        .signed
        .manifest()
        .assets()
        .iter()
        .map(crate::Asset::path)
        .collect();
    let existing_remote = store.list_assets(inputs.manifest_name)?;
    for remote_path in existing_remote.keys() {
        if !declared_paths.contains(remote_path.as_str()) {
            return Err(ReleaseRefusal::MirrorUndeclaredAsset {
                path: remote_path.clone(),
            });
        }
    }

    // 6. Upload missing or mismatched declared assets FIRST in deterministic
    //    canonical path order; skip exact-digest already-uploaded assets.
    let mut uploaded_assets = Vec::new();
    let mut resumed_assets = Vec::new();
    for asset in inputs.signed.manifest().assets() {
        if existing_remote.get(asset.path()) == Some(&asset.digest()) {
            resumed_assets.push(asset.path().to_owned());
            continue;
        }
        let bytes = inputs.local_assets.get(asset.path()).ok_or_else(|| {
            ReleaseRefusal::MirrorMissingAsset {
                path: asset.path().to_owned(),
            }
        })?;
        store.upload_asset(asset.path(), bytes)?;
        uploaded_assets.push(asset.path().to_owned());
    }

    // 7. Write signed manifest LAST (root-last publication boundary).
    let manifest_bytes = inputs.signed.canonical_bytes();
    let manifest_sha256 = sha256_digest(&manifest_bytes);
    store.upload_manifest_root(inputs.manifest_name, &manifest_bytes)?;

    // 8. Re-download the manifest and EVERY declared asset + verify full mirror
    //    set equality (no missing, no extra, no altered bytes).
    let downloaded_manifest_bytes = store
        .download_manifest_root(inputs.manifest_name)?
        .ok_or_else(|| ReleaseRefusal::MirrorMissingAsset {
            path: inputs.manifest_name.to_owned(),
        })?;
    let downloaded_signed =
        SignedReleaseManifest::from_canonical_bytes(&downloaded_manifest_bytes)?;
    downloaded_signed.verify(inputs.trusted_key)?;
    if sha256_digest(&downloaded_manifest_bytes) != manifest_sha256 {
        return Err(ReleaseRefusal::MirrorDigestMismatch {
            path: inputs.manifest_name.to_owned(),
            declared: hex(&manifest_sha256),
            observed: hex(&sha256_digest(&downloaded_manifest_bytes)),
        });
    }

    let remote_listing = store.list_assets(inputs.manifest_name)?;
    for remote_path in remote_listing.keys() {
        if !declared_paths.contains(remote_path.as_str()) {
            return Err(ReleaseRefusal::MirrorUndeclaredAsset {
                path: remote_path.clone(),
            });
        }
    }
    let mut downloaded_digests = BTreeMap::new();
    for asset in downloaded_signed.manifest().assets() {
        let bytes = store.download_asset(asset.path())?;
        downloaded_digests.insert(asset.path().to_owned(), sha256_digest(&bytes));
    }
    reconcile_mirror(downloaded_signed.manifest(), &downloaded_digests)?;

    Ok(PublishReport {
        channel: inputs.channel,
        uploaded_assets,
        resumed_assets,
        manifest_name: inputs.manifest_name.to_owned(),
        manifest_sha256,
        verified_asset_count: downloaded_digests.len(),
    })
}
