#![forbid(unsafe_code)]
//! FG-035a: DSR attempt identities, asset contracts, and the root-last release
//! manifest.
//!
//! A release is the one artefact nobody can re-derive after the fact. If the
//! tree it was built from is not pinned, or the manifest signs a subset of what
//! shipped, or a mirror serves bytes the manifest never named, then every later
//! question — *what exactly was published, and from what* — is unanswerable.
//! This crate is the vocabulary that makes those questions answerable, and it
//! refuses rather than guessing when they are not.
//!
//! # Source and key capability boundaries
//!
//! The release identity never calls `git`, consults a ref/branch, or samples a
//! network service. [`GitObjectTreeAssembler`] reads the caller-named commit
//! directly from this checkout's own loose-object/pack store with first-party
//! parsers, and [`FileReleaseKeyProvider`] derives a package/release key from
//! one explicit owner-only file.  Ambient working-tree bytes are accepted only
//! after the assembled commit tree proves they match exactly.
//!
//! # Distribution publication is a typed refusal here, deliberately
//!
//! `ops/dsr/frankengit.yaml.example` states the operative constraint: *"`full`
//! and `release` deliberately return exit 3 until real implementation
//! conformance/fault/native-artifact gates exist. DSR must not publish a
//! release manifest from this architecture-only repository."*
//!
//! So [`publish`] does not publish. It returns
//! [`ReleaseRefusal::PublicationUnsupported`] naming the gate that is missing.
//! §4 permits exactly this — a subset whose unsupported surface is a typed
//! refusal — and the alternative, a publish path that works before the gates
//! exist, is the forbidden substitute.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::fmt::Write as _;

use fgit_crypto::{
    DetachedSignature, Digest, IdentityDomain, KeyEpoch, KeyPurpose, PUBLIC_KEY_BYTES,
    PackageRelease, SIGNATURE_BYTES, SecretKey, VerifyingKey,
};
use fgit_evidence::compat_ledger::{CompatibilityLedger, ReleaseProfile};
use fgit_types::label::{SchemaFamily, SchemaId};
use fgit_types::native::{GitHashAlgorithm, GitOid, GitOidSha1, GitOidSha256};

mod attempt_runner;
pub mod notes;
pub mod publication;
mod release_key;
pub mod sbom;
mod source_snapshot;

pub use attempt_runner::{
    AttemptJournal, AttemptRunnerRefusal, FilesystemAssetInventory, MatrixOutcome, ResumeDecision,
    TargetAsset, TargetMatrix, TargetRecord, TargetSpec, TargetStep, TargetStepResult,
    UnavailableTargetStep,
};
pub use notes::{
    GeneratedReleaseNotes, KnownLimitBug, generate_release_notes, parse_notes_recorded_bug_ids,
    parse_open_p0_p1_bugs_from_jsonl, verify_notes_fresh,
};
pub use publication::{
    DEFAULT_MANIFEST_FILENAME, DirectoryPublicationStore, GateReceipt, PreparedSigningBody,
    PublicationStore, PublishInputs, PublishReport, REHEARSAL_ASSET_MARKER, ReleaseChannel,
    SigningKeyRole, assemble_signed_manifest, decode_detached_signature, encode_detached_signature,
    publish_verified_release, sign_prepared_body_offline, validate_channel_contract,
};
pub use release_key::{FileReleaseKeyProvider, ReleaseKeyProvider, ReleaseKeyRefusal};
pub use sbom::{
    LockedPackage, RELEASE_LICENSE_SPDX, generate_cyclonedx_sbom_json, generate_provenance_json,
    parse_cargo_lock,
};
pub use source_snapshot::{CommitDerivedSnapshot, GitObjectTreeAssembler, SourceSnapshotRefusal};

/// Stable repository-owned entrypoint name used by the dormant release lane.
///
/// The probe only establishes that the durable attempt-runner vocabulary is
/// wired into repository-owned tooling. It does not execute a target, publish
/// a manifest, or promote `scripts/verify.sh release` beyond its required
/// typed exit-3 refusal.
pub const ATTEMPT_RUNNER_ENTRYPOINT: &str = "fgit-release-attempt";

/// Schema of the unsigned release-manifest body covered by a release key.
pub const RELEASE_MANIFEST_SCHEMA: SchemaId = SchemaId::new(
    SchemaFamily::from_static("frankengit.release-manifest"),
    1,
    1,
);

const RELEASE_MANIFEST_DOMAIN: &[u8] = b"frankengit/release-local-manifest/v2\0";
const SIGNED_RELEASE_MANIFEST_DOMAIN: &[u8] = b"frankengit/signed-release-manifest/v2\0";
const MAX_SIGNED_MANIFEST_ASSETS: usize = 32_768;

/// Hex, lowercase, for rendering digests inside identity preimages.
fn hex(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        // `write!` into the buffer rather than allocating a String per byte.
        let _ignored = write!(out, "{byte:02x}");
    }
    out
}

// ---------------------------------------------------------------------------
// Refusals
// ---------------------------------------------------------------------------

/// Why a release attempt, asset contract, or reconciliation was refused.
///
/// Every variant carries the numbers or names that produced it. A refusal a
/// release engineer cannot act on at 3am is barely better than a panic.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ReleaseRefusal {
    /// The declared source tree has uncommitted modifications.
    ///
    /// A release built from an unpinned tree cannot be reproduced, so this is
    /// refused before an identity is minted rather than recorded as a caveat.
    DirtyWorkingTree {
        /// How many declared entries were dirty.
        dirty: usize,
        /// The first dirty path in canonical order, so the message names one.
        first: String,
    },
    /// The tree declared no files at all.
    EmptyTree,
    /// An asset set with nothing in it cannot be a release.
    EmptyAssetSet,
    /// The same path was declared twice.
    ///
    /// Two entries for one path make "the complete asset set" ambiguous, and an
    /// ambiguous denominator defeats the coverage check below.
    DuplicateAsset {
        /// The repeated path.
        path: String,
    },
    /// The signature does not cover every declared asset.
    ///
    /// This is the acceptance line "manifest signature covers the complete
    /// asset set", enforced as a denominator rather than a spot check.
    SignatureCoverageIncomplete {
        /// Assets the signature covers.
        signed: usize,
        /// Assets the manifest declares.
        declared: usize,
        /// First declared-but-unsigned path, in canonical order.
        first_unsigned: String,
    },
    /// The signature covers a path the manifest never declared.
    ///
    /// The mirror image of incomplete coverage, and the more dangerous
    /// direction: it means something was signed that the contract does not
    /// account for.
    SignatureCoversUndeclared {
        /// The signed path with no declaration.
        path: String,
    },
    /// The detached envelope was not made with the release-signing purpose.
    ReleaseSignatureWrongPurpose {
        /// The purpose the envelope declared.
        observed: KeyPurpose,
    },
    /// The release signature did not verify against the independently supplied
    /// release-purpose trust anchor and canonical manifest body.
    ReleaseSignatureInvalid,
    /// A persisted signed manifest did not use the exact canonical framing.
    ManifestEncodingInvalid {
        /// The structural condition that failed without exposing untrusted
        /// body bytes in diagnostics.
        reason: &'static str,
    },
    /// A mirror is missing an asset the manifest declares.
    MirrorMissingAsset {
        /// The absent path.
        path: String,
    },
    /// A mirror serves an asset the manifest never declared.
    MirrorUndeclaredAsset {
        /// The extra path.
        path: String,
    },
    /// A mirror's bytes do not match the declared digest.
    MirrorDigestMismatch {
        /// The tampered path.
        path: String,
        /// What the manifest committed to.
        declared: String,
        /// What the mirror served.
        observed: String,
    },
    /// Publication is not available in this repository yet.
    PublicationUnsupported {
        /// The gate that must exist first.
        missing_gate: &'static str,
    },
    /// The FG-090 compatibility ledger does not satisfy the selected release profile.
    CompatibilityLedgerUnsatisfied {
        /// Release profile evaluated by the ledger.
        profile: ReleaseProfile,
        /// Exact typed refusal reason from `fgit_evidence::compat_ledger`.
        detail: String,
    },
    /// The compatibility ledger was evaluated for a different source commit than
    /// the release manifest's pinned attempt identity.
    CompatibilityLedgerRevisionMismatch {
        /// Source commit pinned by `ReleaseManifest`.
        manifest_commit: String,
        /// Revision evaluated by `CompatibilityLedger`.
        ledger_revision: String,
    },
    /// Locked dependency input for SBOM generation was missing or malformed.
    SbomInputInvalid {
        /// Exact structural reason.
        reason: &'static str,
    },
    /// Issue-tracker or notes-metadata input for release notes was malformed.
    ReleaseNotesInputInvalid {
        /// Exact structural reason.
        reason: &'static str,
    },
    /// At least one open P0 or P1 bug appeared after release notes were generated.
    ReleaseNotesStale {
        /// Newly opened P0/P1 bug IDs not present in the generated notes.
        newly_opened: Vec<String>,
    },
    /// Build channel, key role, or asset naming violated channel separation.
    ChannelPolicyViolation {
        /// Actionable explanation of the channel violation.
        detail: String,
    },
    /// Single-node gate receipt was absent, red, incomplete, or mismatched.
    GateReceiptInvalid {
        /// Actionable explanation of why the gate receipt did not clear.
        reason: String,
    },
    /// Publication store I/O failed before or during reconciliation.
    PublicationTransportFailed {
        /// Operation name.
        operation: &'static str,
        /// Underlying failure detail.
        detail: String,
    },
}

impl fmt::Display for ReleaseRefusal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::DirtyWorkingTree { dirty, first } => write!(
                f,
                "{dirty} declared source entries are dirty (first: {first}); a release \
                 built from an unpinned tree cannot be reproduced"
            ),
            Self::EmptyTree => f.write_str("a source tree declaring no files has no identity"),
            Self::EmptyAssetSet => f.write_str("an empty asset set is not a release"),
            Self::DuplicateAsset { path } => write!(
                f,
                "asset {path} is declared twice, so the complete asset set is ambiguous"
            ),
            Self::SignatureCoverageIncomplete {
                signed,
                declared,
                first_unsigned,
            } => write!(
                f,
                "the signature covers {signed} of {declared} declared assets; {first_unsigned} \
                 is unsigned, so the manifest does not commit to what shipped"
            ),
            Self::SignatureCoversUndeclared { path } => write!(
                f,
                "the signature covers {path}, which the manifest never declared"
            ),
            Self::ReleaseSignatureWrongPurpose { observed } => write!(
                f,
                "the release manifest names {observed} rather than the required package/release key purpose"
            ),
            Self::ReleaseSignatureInvalid => f.write_str(
                "the release manifest signature does not verify against the configured release key",
            ),
            Self::ManifestEncodingInvalid { reason } => {
                write!(
                    f,
                    "the signed release manifest is not canonically encoded: {reason}"
                )
            }
            Self::MirrorMissingAsset { path } => {
                write!(f, "the mirror is missing declared asset {path}")
            }
            Self::MirrorUndeclaredAsset { path } => {
                write!(
                    f,
                    "the mirror serves {path}, which the manifest never declared"
                )
            }
            Self::MirrorDigestMismatch {
                path,
                declared,
                observed,
            } => write!(
                f,
                "mirror asset {path} is {observed} but the manifest committed to {declared}"
            ),
            Self::PublicationUnsupported { missing_gate } => write!(
                f,
                "release publication is unavailable until {missing_gate} exists; \
                 this repository must not publish a release manifest"
            ),
            Self::CompatibilityLedgerUnsatisfied { profile, detail } => write!(
                f,
                "compatibility ledger gate failed for profile {profile}: {detail}"
            ),
            Self::CompatibilityLedgerRevisionMismatch {
                manifest_commit,
                ledger_revision,
            } => write!(
                f,
                "compatibility ledger revision {ledger_revision} does not match manifest \
                 source commit {manifest_commit}"
            ),
            Self::SbomInputInvalid { reason } => {
                write!(f, "SBOM dependency input is invalid: {reason}")
            }
            Self::ReleaseNotesInputInvalid { reason } => {
                write!(f, "release notes input is invalid: {reason}")
            }
            Self::ReleaseNotesStale { newly_opened } => write!(
                f,
                "release notes are stale: {} open P0/P1 bug(s) appeared after notes were generated ({}); regenerate release notes before publishing",
                newly_opened.len(),
                newly_opened.join(", ")
            ),
            Self::ChannelPolicyViolation { detail } => {
                write!(f, "release channel policy violation: {detail}")
            }
            Self::GateReceiptInvalid { reason } => {
                write!(f, "release gate receipt refused: {reason}")
            }
            Self::PublicationTransportFailed { operation, detail } => {
                write!(f, "publication transport {operation} failed: {detail}")
            }
        }
    }
}

impl std::error::Error for ReleaseRefusal {}

// ---------------------------------------------------------------------------
// Attempt identity
// ---------------------------------------------------------------------------

/// Whether a declared source entry matches its committed content.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum EntryState {
    /// The working copy matches what was committed.
    Clean,
    /// The working copy differs, so the tree is not pinned.
    Dirty,
}

/// One declared source file and its content digest.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SourceEntry {
    path: String,
    digest: [u8; 32],
    state: EntryState,
}

impl SourceEntry {
    /// Declare a source entry.
    #[must_use]
    pub fn new(path: impl Into<String>, digest: [u8; 32], state: EntryState) -> Self {
        Self {
            path: path.into(),
            digest,
            state,
        }
    }

    /// The declared path.
    #[must_use]
    pub fn path(&self) -> &str {
        &self.path
    }

    /// Whether this entry is pinned.
    #[must_use]
    pub const fn state(&self) -> EntryState {
        self.state
    }

    /// The committed content digest.
    #[must_use]
    pub const fn digest(&self) -> [u8; 32] {
        self.digest
    }
}

/// The declared state of a source tree at attempt time.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct TreeSnapshot {
    entries: BTreeMap<String, SourceEntry>,
}

impl TreeSnapshot {
    /// An empty snapshot.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Declare one entry, replacing any previous declaration for that path.
    ///
    /// Replacement rather than duplication is deliberate: a `BTreeMap` keyed by
    /// path makes "two states for one file" unrepresentable, so the dirty check
    /// below cannot be defeated by declaring a path twice.
    #[must_use]
    pub fn with(mut self, entry: SourceEntry) -> Self {
        self.entries.insert(entry.path.clone(), entry);
        self
    }

    /// Number of declared entries.
    #[must_use]
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// Whether nothing is declared.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Every dirty path, in canonical order.
    #[must_use]
    pub fn dirty_paths(&self) -> Vec<&str> {
        self.entries
            .values()
            .filter(|entry| entry.state == EntryState::Dirty)
            .map(|entry| entry.path.as_str())
            .collect()
    }

    /// Entries in the tree's canonical path order.
    #[must_use]
    pub fn entries(&self) -> impl Iterator<Item = &SourceEntry> {
        self.entries.values()
    }

    /// The tree digest, over paths and content digests in canonical order.
    ///
    /// Ordering comes from the `BTreeMap`, never from iteration order of a hash
    /// container — §5.3 forbids publication semantics that depend on map
    /// iteration order, and a tree digest is exactly that kind of semantics.
    #[must_use]
    pub fn tree_digest(&self) -> [u8; 32] {
        let mut preimage = String::new();
        for entry in self.entries.values() {
            preimage.push_str(&entry.path);
            preimage.push('\0');
            preimage.push_str(&hex(&entry.digest));
            preimage.push('\n');
        }
        fgit_crypto::sha256_digest(preimage.as_bytes())
    }
}

/// Toolchain identity, declared rather than probed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ToolchainIdentity {
    /// Exact `rustc` version string.
    pub rustc: String,
    /// Exact `cargo` version string.
    pub cargo: String,
    /// The dated nightly pinned by `rust-toolchain.toml`.
    pub pinned_channel: String,
}

/// Where the attempt ran.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HostFingerprint {
    /// Target triple.
    pub target: String,
    /// Operating-system identifier.
    pub os: String,
    /// Architecture identifier.
    pub arch: String,
}

/// Everything an attempt is a function of.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AttemptInputs {
    /// The exact Git commit whose object tree supplied `tree`.
    ///
    /// The release entrypoint obtains this only from
    /// [`GitObjectTreeAssembler`], which reads the checkout's own object store
    /// without a `git` subprocess.  Keeping it in the identity preimage makes
    /// a tree digest from a different commit unable to claim this source.
    pub source_commit: GitOid,
    /// Declared source tree.
    pub tree: TreeSnapshot,
    /// Declared toolchain.
    pub toolchain: ToolchainIdentity,
    /// Declared host.
    pub host: HostFingerprint,
    /// The exact command, already split.
    pub command: Vec<String>,
    /// Allowlisted environment, canonically ordered.
    pub env: BTreeMap<String, String>,
}

impl AttemptInputs {
    /// Builds identity inputs from the only production source boundary: an
    /// exact commit-derived tree snapshot.  Callers cannot accidentally pair
    /// a tree from one commit with an OID from another through this entrypoint.
    #[must_use]
    pub fn from_commit_snapshot(
        snapshot: CommitDerivedSnapshot,
        toolchain: ToolchainIdentity,
        host: HostFingerprint,
        command: Vec<String>,
        env: BTreeMap<String, String>,
    ) -> Self {
        Self {
            source_commit: snapshot.commit(),
            tree: snapshot.into_tree(),
            toolchain,
            host,
            command,
            env,
        }
    }
}

/// A reproducible identity for one release attempt.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AttemptIdentity {
    digest: [u8; 32],
    tree_digest: [u8; 32],
    source_commit: GitOid,
}

impl AttemptIdentity {
    /// The attempt identity.
    #[must_use]
    pub const fn digest(&self) -> [u8; 32] {
        self.digest
    }

    /// The tree digest it was bound to.
    #[must_use]
    pub const fn tree_digest(&self) -> [u8; 32] {
        self.tree_digest
    }

    /// Exact Git commit whose object tree was assembled for this attempt.
    #[must_use]
    pub const fn source_commit(&self) -> GitOid {
        self.source_commit
    }

    /// Lowercase hex rendering of the identity.
    #[must_use]
    pub fn to_hex(&self) -> String {
        hex(&self.digest)
    }
}

/// Bind declared inputs into an attempt identity.
///
/// # Errors
///
/// [`ReleaseRefusal::EmptyTree`] when nothing is declared, and
/// [`ReleaseRefusal::DirtyWorkingTree`] when any declared entry is dirty — the
/// acceptance line "dirty working tree refuses release attempts", enforced
/// before an identity exists rather than annotated onto one.
pub fn attempt_identity(inputs: &AttemptInputs) -> Result<AttemptIdentity, ReleaseRefusal> {
    if inputs.tree.is_empty() {
        return Err(ReleaseRefusal::EmptyTree);
    }
    let dirty = inputs.tree.dirty_paths();
    if let Some(first) = dirty.first() {
        return Err(ReleaseRefusal::DirtyWorkingTree {
            dirty: dirty.len(),
            first: (*first).to_owned(),
        });
    }

    let tree_digest = inputs.tree.tree_digest();
    let mut preimage = String::new();
    preimage.push_str("fgit-release/attempt/v2\n");
    preimage.push_str(inputs.source_commit.algorithm().as_str());
    preimage.push(':');
    preimage.push_str(&inputs.source_commit.to_string());
    preimage.push('\n');
    preimage.push_str(&hex(&tree_digest));
    preimage.push('\n');
    preimage.push_str(&inputs.toolchain.rustc);
    preimage.push('\n');
    preimage.push_str(&inputs.toolchain.cargo);
    preimage.push('\n');
    preimage.push_str(&inputs.toolchain.pinned_channel);
    preimage.push('\n');
    preimage.push_str(&inputs.host.target);
    preimage.push('\n');
    preimage.push_str(&inputs.host.os);
    preimage.push('\n');
    preimage.push_str(&inputs.host.arch);
    preimage.push('\n');
    for argument in &inputs.command {
        preimage.push_str(argument);
        preimage.push('\0');
    }
    preimage.push('\n');
    for (key, value) in &inputs.env {
        preimage.push_str(key);
        preimage.push('=');
        preimage.push_str(value);
        preimage.push('\n');
    }

    Ok(AttemptIdentity {
        digest: fgit_crypto::sha256_digest(preimage.as_bytes()),
        tree_digest,
        source_commit: inputs.source_commit,
    })
}

// ---------------------------------------------------------------------------
// Asset contract and manifest
// ---------------------------------------------------------------------------

/// One released artefact and the digest the manifest commits to.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Asset {
    path: String,
    digest: [u8; 32],
}

impl Asset {
    /// Declare an asset.
    #[must_use]
    pub fn new(path: impl Into<String>, digest: [u8; 32]) -> Self {
        Self {
            path: path.into(),
            digest,
        }
    }

    /// The declared path.
    #[must_use]
    pub fn path(&self) -> &str {
        &self.path
    }

    /// The committed digest.
    #[must_use]
    pub const fn digest(&self) -> [u8; 32] {
        self.digest
    }
}

/// The root-last release manifest.
///
/// "Root-last" is the §5.4 discipline: the manifest — the root that makes the
/// release canonical — is only valid once every asset beneath it is accounted
/// for. [`ReleaseManifest::validate`] is that check, and it is a denominator
/// comparison rather than a sample.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReleaseManifest {
    attempt: AttemptIdentity,
    assets: Vec<Asset>,
    signed_paths: BTreeSet<String>,
}

impl ReleaseManifest {
    /// Assemble a manifest from an attempt, its assets, and the paths the
    /// signature covers.
    ///
    /// # Errors
    ///
    /// [`ReleaseRefusal::EmptyAssetSet`] for no assets, and
    /// [`ReleaseRefusal::DuplicateAsset`] when one path is declared twice —
    /// refused here rather than deduplicated, because silently collapsing a
    /// duplicate would change what "the complete asset set" means.
    pub fn new(
        attempt: AttemptIdentity,
        assets: Vec<Asset>,
        signed_paths: BTreeSet<String>,
    ) -> Result<Self, ReleaseRefusal> {
        if assets.is_empty() {
            return Err(ReleaseRefusal::EmptyAssetSet);
        }
        let mut seen = BTreeSet::new();
        for asset in &assets {
            if !seen.insert(asset.path.clone()) {
                return Err(ReleaseRefusal::DuplicateAsset {
                    path: asset.path.clone(),
                });
            }
        }
        Ok(Self {
            attempt,
            assets,
            signed_paths,
        })
    }

    /// The attempt this manifest is bound to.
    #[must_use]
    pub const fn attempt(&self) -> &AttemptIdentity {
        &self.attempt
    }

    /// Declared assets.
    #[must_use]
    pub fn assets(&self) -> &[Asset] {
        &self.assets
    }

    /// Check that the signature covers exactly the declared asset set.
    ///
    /// Both directions are checked. Incomplete coverage means the manifest does
    /// not commit to something that shipped; coverage of an undeclared path
    /// means something was signed that the contract does not account for. A
    /// check that only counted would miss the second.
    ///
    /// # Errors
    ///
    /// [`ReleaseRefusal::SignatureCoverageIncomplete`] or
    /// [`ReleaseRefusal::SignatureCoversUndeclared`].
    pub fn validate(&self) -> Result<(), ReleaseRefusal> {
        let declared: BTreeSet<&str> = self
            .assets
            .iter()
            .map(|asset| asset.path.as_str())
            .collect();

        for path in &self.signed_paths {
            if !declared.contains(path.as_str()) {
                return Err(ReleaseRefusal::SignatureCoversUndeclared { path: path.clone() });
            }
        }
        for path in &declared {
            if !self.signed_paths.contains(*path) {
                return Err(ReleaseRefusal::SignatureCoverageIncomplete {
                    signed: self.signed_paths.len(),
                    declared: declared.len(),
                    first_unsigned: (*path).to_owned(),
                });
            }
        }
        Ok(())
    }

    /// Returns the canonical unsigned body that a release-purpose key covers.
    ///
    /// This is deliberately public so an independent verifier can reconstruct
    /// exactly the bytes named by [`SignedReleaseManifest`], rather than
    /// trusting a producer-provided digest or presentation rendering.
    #[must_use]
    pub fn canonical_body(&self) -> Vec<u8> {
        let asset_bytes = self
            .assets
            .iter()
            .map(|asset| asset.path.len())
            .sum::<usize>();
        let mut body = Vec::with_capacity(
            RELEASE_MANIFEST_DOMAIN.len()
                + self.attempt.digest.len()
                + self.attempt.tree_digest.len()
                + 1
                + self.attempt.source_commit.as_bytes().len()
                + std::mem::size_of::<u32>()
                + asset_bytes
                + self.assets.len() * (std::mem::size_of::<u32>() + 32),
        );
        body.extend_from_slice(RELEASE_MANIFEST_DOMAIN);
        body.extend_from_slice(&self.attempt.digest);
        body.extend_from_slice(&self.attempt.tree_digest);
        body.push(match self.attempt.source_commit.algorithm() {
            GitHashAlgorithm::Sha1 => 1,
            GitHashAlgorithm::Sha256 => 2,
        });
        body.extend_from_slice(self.attempt.source_commit.as_bytes());
        body.extend_from_slice(
            &u32::try_from(self.assets.len())
                .expect("the release attempt matrix bounds its asset denominator")
                .to_be_bytes(),
        );
        for asset in &self.assets {
            body.extend_from_slice(
                &u32::try_from(asset.path.len())
                    .expect("a String length fits in the signed manifest wire width")
                    .to_be_bytes(),
            );
            body.extend_from_slice(asset.path.as_bytes());
            body.extend_from_slice(&asset.digest);
        }
        body
    }

    /// Signs this complete manifest body with the existing package/release
    /// purpose. The type parameter makes signing with an identity, evidence,
    /// or tenant-encryption key unrepresentable at the call site.
    pub fn sign(
        self,
        key: &SecretKey<PackageRelease>,
    ) -> Result<SignedReleaseManifest, ReleaseRefusal> {
        self.validate()?;
        let signature = key.sign(
            IdentityDomain::ReleaseAsset,
            RELEASE_MANIFEST_SCHEMA,
            &self.canonical_body(),
        );
        Ok(SignedReleaseManifest {
            manifest: self,
            signature,
        })
    }

    /// Validates both complete asset signature coverage and FG-090
    /// compatibility-ledger admissibility for the exact pinned source commit
    /// (`frankengit-p1rs`).
    ///
    /// Fails closed whenever any claimed row in `ledger` is missing, partial,
    /// failed, regressed, or stale, or when `ledger` was evaluated against a
    /// different commit revision than `self.attempt().source_commit()`.
    pub fn validate_with_compatibility_ledger(
        &self,
        ledger: &CompatibilityLedger,
    ) -> Result<CompatibilityGateAttestation, ReleaseRefusal> {
        self.validate()?;
        verify_compatibility_ledger_gate(self, ledger)
    }

    /// Validates asset coverage AND the FG-090 compatibility ledger before
    /// signing the release manifest (`frankengit-p1rs`), preventing any signed
    /// manifest from being minted over an unsatisfied compatibility ledger.
    pub fn sign_with_compatibility_ledger(
        self,
        key: &SecretKey<PackageRelease>,
        ledger: &CompatibilityLedger,
    ) -> Result<(SignedReleaseManifest, CompatibilityGateAttestation), ReleaseRefusal> {
        let attestation = self.validate_with_compatibility_ledger(ledger)?;
        let signed = self.sign(key)?;
        Ok((signed, attestation))
    }
}

/// Verified FG-090 compatibility-ledger gate attestation bound to one release
/// manifest's exact source commit (`frankengit-p1rs`).
///
/// Constructible only through [`ReleaseManifest::validate_with_compatibility_ledger`]
/// or [`ReleaseManifest::sign_with_compatibility_ledger`] after `fgit_evidence::compat_ledger`
/// proves zero blocking rows and emits valid FG-055 `EvidenceRecord` claims.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CompatibilityGateAttestation {
    profile: ReleaseProfile,
    revision: String,
    toolchain: String,
    target_digest: Digest,
    generated_digest: Digest,
    claim_record_count: usize,
}

impl CompatibilityGateAttestation {
    /// Release profile cleared by the compatibility ledger.
    #[must_use]
    pub const fn profile(&self) -> ReleaseProfile {
        self.profile
    }

    /// Exact source commit revision cleared by the compatibility ledger.
    #[must_use]
    pub fn revision(&self) -> &str {
        &self.revision
    }

    /// Dated toolchain pinned by the compatibility ledger.
    #[must_use]
    pub fn toolchain(&self) -> &str {
        &self.toolchain
    }

    /// Canonical digest of the 57-row target matrix.
    #[must_use]
    pub const fn target_digest(&self) -> &Digest {
        &self.target_digest
    }

    /// Canonical digest of the generated compatibility ledger.
    #[must_use]
    pub const fn generated_digest(&self) -> &Digest {
        &self.generated_digest
    }

    /// Number of admissible FG-055 `EvidenceRecord` claim records emitted.
    #[must_use]
    pub const fn claim_record_count(&self) -> usize {
        self.claim_record_count
    }
}

fn verify_compatibility_ledger_gate(
    manifest: &ReleaseManifest,
    ledger: &CompatibilityLedger,
) -> Result<CompatibilityGateAttestation, ReleaseRefusal> {
    let manifest_commit = manifest.attempt().source_commit().to_string();
    let ledger_revision = ledger.context().expected_revision.clone();
    if manifest_commit != ledger_revision {
        return Err(ReleaseRefusal::CompatibilityLedgerRevisionMismatch {
            manifest_commit,
            ledger_revision,
        });
    }
    let profile = ledger.context().selected_profile;
    let bundle = ledger.emit_release_claims().map_err(|error| {
        let detail = match &error {
            fgit_evidence::compat_ledger::CompatLedgerRefusal::ReleaseGateBlocked {
                blocking_rows,
                ..
            } => {
                let ids: Vec<String> = blocking_rows
                    .iter()
                    .map(|(id, status, _)| format!("{id} ({status})"))
                    .collect();
                format!("{error}: {}", ids.join(", "))
            }
            _ => error.to_string(),
        };
        ReleaseRefusal::CompatibilityLedgerUnsatisfied { profile, detail }
    })?;
    if bundle.claim_records.is_empty() {
        return Err(ReleaseRefusal::CompatibilityLedgerUnsatisfied {
            profile,
            detail: "compatibility ledger emitted zero release claim records".to_owned(),
        });
    }
    Ok(CompatibilityGateAttestation {
        profile: bundle.profile,
        revision: bundle.revision,
        toolchain: bundle.toolchain,
        target_digest: bundle.target_digest,
        generated_digest: bundle.generated_digest,
        claim_record_count: bundle.claim_records.len(),
    })
}

/// A complete release-manifest body and its detached release-purpose signature.
///
/// The body retains the exact asset denominator; the envelope provides
/// authorship evidence over that body. Neither the envelope's declared public
/// key nor its presence alone is trusted: callers use [`Self::verify`] with
/// their independently configured release-purpose key before accepting it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SignedReleaseManifest {
    manifest: ReleaseManifest,
    signature: DetachedSignature,
}

impl SignedReleaseManifest {
    /// Reassembles a persisted manifest body and its detached envelope.
    ///
    /// Parsing code may use this to represent untrusted bytes. Callers must
    /// still invoke [`Self::verify`] with an independently trusted key before
    /// treating the result as a release root.
    #[must_use]
    pub const fn from_parts(manifest: ReleaseManifest, signature: DetachedSignature) -> Self {
        Self {
            manifest,
            signature,
        }
    }

    /// Parses the canonical root bytes into a still-untrusted signed manifest.
    ///
    /// This only establishes bounded structural framing. The caller must use
    /// [`Self::verify`] with its independently configured release-purpose key
    /// before accepting the parsed root.
    pub fn from_canonical_bytes(bytes: &[u8]) -> Result<Self, ReleaseRefusal> {
        let mut cursor = 0;
        take_exact(
            bytes,
            &mut cursor,
            SIGNED_RELEASE_MANIFEST_DOMAIN.len(),
            "root domain",
        )
        .and_then(|domain| {
            (domain == SIGNED_RELEASE_MANIFEST_DOMAIN)
                .then_some(())
                .ok_or(ReleaseRefusal::ManifestEncodingInvalid {
                    reason: "root domain differs",
                })
        })?;
        let body_length = usize::try_from(read_u32(bytes, &mut cursor, "body length")?)
            .expect("u32 always fits usize on supported targets");
        let body = take_exact(bytes, &mut cursor, body_length, "body")?;
        let manifest = parse_manifest_body(body)?;
        let scheme = read_u16(bytes, &mut cursor, "signature scheme")?;
        let purpose = KeyPurpose::from_code_point(read_u16(bytes, &mut cursor, "key purpose")?)
            .ok_or(ReleaseRefusal::ManifestEncodingInvalid {
                reason: "key purpose is unallocated",
            })?;
        let epoch = KeyEpoch::new(read_u32(bytes, &mut cursor, "key epoch")?).ok_or(
            ReleaseRefusal::ManifestEncodingInvalid {
                reason: "key epoch is zero",
            },
        )?;
        let key_commitment = copy_exact::<32>(bytes, &mut cursor, "key commitment")?;
        let verifying_key = copy_exact::<PUBLIC_KEY_BYTES>(bytes, &mut cursor, "verifying key")?;
        let signature = copy_exact::<SIGNATURE_BYTES>(bytes, &mut cursor, "signature bytes")?;
        if cursor != bytes.len() {
            return Err(ReleaseRefusal::ManifestEncodingInvalid {
                reason: "trailing root bytes",
            });
        }
        let signature = DetachedSignature::from_wire(
            scheme,
            purpose,
            epoch,
            key_commitment,
            &verifying_key,
            &signature,
        )
        .map_err(|_| ReleaseRefusal::ManifestEncodingInvalid {
            reason: "detached envelope is invalid",
        })?;
        Ok(Self::from_parts(manifest, signature))
    }

    /// The complete unsigned asset contract covered by this signature.
    #[must_use]
    pub const fn manifest(&self) -> &ReleaseManifest {
        &self.manifest
    }

    /// The detached signature envelope.
    #[must_use]
    pub const fn signature(&self) -> DetachedSignature {
        self.signature
    }

    /// Verifies purpose, asset coverage, and the detached signature.
    ///
    /// The supplied key is a caller-owned trust decision. In particular, this
    /// method never verifies against the key merely declared inside the
    /// envelope.
    pub fn verify(&self, trusted_release_key: &VerifyingKey) -> Result<(), ReleaseRefusal> {
        self.manifest.validate()?;
        if self.signature.purpose() != KeyPurpose::PackageRelease {
            return Err(ReleaseRefusal::ReleaseSignatureWrongPurpose {
                observed: self.signature.purpose(),
            });
        }
        self.signature
            .verify_with(
                trusted_release_key,
                IdentityDomain::ReleaseAsset,
                RELEASE_MANIFEST_SCHEMA,
                &self.manifest.canonical_body(),
            )
            .map_err(|_| ReleaseRefusal::ReleaseSignatureInvalid)
    }

    /// Canonical root bytes: an unsigned body followed by the complete
    /// detached-envelope fields. The root is written only after every target
    /// has passed and this value has been signature-verified.
    #[must_use]
    pub fn canonical_bytes(&self) -> Vec<u8> {
        let body = self.manifest.canonical_body();
        let body_length = u32::try_from(body.len())
            .expect("the release manifest body is bounded by its asset contracts");
        let mut bytes = Vec::with_capacity(
            SIGNED_RELEASE_MANIFEST_DOMAIN.len()
                + std::mem::size_of::<u32>()
                + body.len()
                + std::mem::size_of::<u16>() * 2
                + std::mem::size_of::<u32>()
                + self.signature.key_commitment().len()
                + self.signature.declared_verifying_key().as_bytes().len()
                + self.signature.signature().len(),
        );
        bytes.extend_from_slice(SIGNED_RELEASE_MANIFEST_DOMAIN);
        bytes.extend_from_slice(&body_length.to_be_bytes());
        bytes.extend_from_slice(&body);
        bytes.extend_from_slice(&self.signature.scheme().to_be_bytes());
        bytes.extend_from_slice(&self.signature.purpose().code_point().to_be_bytes());
        bytes.extend_from_slice(&self.signature.epoch().get().to_be_bytes());
        bytes.extend_from_slice(self.signature.key_commitment());
        bytes.extend_from_slice(self.signature.declared_verifying_key().as_bytes());
        bytes.extend_from_slice(self.signature.signature());
        bytes
    }
}

fn parse_manifest_body(body: &[u8]) -> Result<ReleaseManifest, ReleaseRefusal> {
    let mut cursor = 0;
    take_exact(
        body,
        &mut cursor,
        RELEASE_MANIFEST_DOMAIN.len(),
        "manifest domain",
    )
    .and_then(|domain| {
        (domain == RELEASE_MANIFEST_DOMAIN).then_some(()).ok_or(
            ReleaseRefusal::ManifestEncodingInvalid {
                reason: "manifest domain differs",
            },
        )
    })?;
    let digest = copy_exact::<32>(body, &mut cursor, "attempt digest")?;
    let tree_digest = copy_exact::<32>(body, &mut cursor, "tree digest")?;
    let source_algorithm = match *take_exact(body, &mut cursor, 1, "source algorithm")?
        .first()
        .expect("one byte was taken")
    {
        1 => GitHashAlgorithm::Sha1,
        2 => GitHashAlgorithm::Sha256,
        _ => {
            return Err(ReleaseRefusal::ManifestEncodingInvalid {
                reason: "source algorithm is unallocated",
            });
        }
    };
    let source_commit = match source_algorithm {
        GitHashAlgorithm::Sha1 => GitOid::Sha1(GitOidSha1::from_bytes(copy_exact::<20>(
            body,
            &mut cursor,
            "source commit SHA-1",
        )?)),
        GitHashAlgorithm::Sha256 => GitOid::Sha256(GitOidSha256::from_bytes(copy_exact::<32>(
            body,
            &mut cursor,
            "source commit SHA-256",
        )?)),
    };
    let asset_count = usize::try_from(read_u32(body, &mut cursor, "asset count")?)
        .expect("u32 always fits usize on supported targets");
    if asset_count > MAX_SIGNED_MANIFEST_ASSETS {
        return Err(ReleaseRefusal::ManifestEncodingInvalid {
            reason: "asset count exceeds release matrix bound",
        });
    }
    let mut assets = Vec::with_capacity(asset_count);
    for _ in 0..asset_count {
        let path_length = usize::try_from(read_u32(body, &mut cursor, "asset path length")?)
            .expect("u32 always fits usize on supported targets");
        let path =
            String::from_utf8(take_exact(body, &mut cursor, path_length, "asset path")?.to_vec())
                .map_err(|_| ReleaseRefusal::ManifestEncodingInvalid {
                reason: "asset path is not UTF-8",
            })?;
        let digest = copy_exact::<32>(body, &mut cursor, "asset digest")?;
        assets.push(Asset::new(path, digest));
    }
    if cursor != body.len() {
        return Err(ReleaseRefusal::ManifestEncodingInvalid {
            reason: "trailing manifest body bytes",
        });
    }
    let signed_paths = assets
        .iter()
        .map(|asset| asset.path.clone())
        .collect::<BTreeSet<_>>();
    ReleaseManifest::new(
        AttemptIdentity {
            digest,
            tree_digest,
            source_commit,
        },
        assets,
        signed_paths,
    )
}

fn read_u16(bytes: &[u8], cursor: &mut usize, field: &'static str) -> Result<u16, ReleaseRefusal> {
    Ok(u16::from_be_bytes(copy_exact::<2>(bytes, cursor, field)?))
}

fn read_u32(bytes: &[u8], cursor: &mut usize, field: &'static str) -> Result<u32, ReleaseRefusal> {
    Ok(u32::from_be_bytes(copy_exact::<4>(bytes, cursor, field)?))
}

fn copy_exact<const N: usize>(
    bytes: &[u8],
    cursor: &mut usize,
    field: &'static str,
) -> Result<[u8; N], ReleaseRefusal> {
    let mut output = [0_u8; N];
    output.copy_from_slice(take_exact(bytes, cursor, N, field)?);
    Ok(output)
}

fn take_exact<'a>(
    bytes: &'a [u8],
    cursor: &mut usize,
    length: usize,
    field: &'static str,
) -> Result<&'a [u8], ReleaseRefusal> {
    let end = cursor
        .checked_add(length)
        .ok_or(ReleaseRefusal::ManifestEncodingInvalid {
            reason: "field length overflows",
        })?;
    let field_bytes = bytes
        .get(*cursor..end)
        .ok_or(ReleaseRefusal::ManifestEncodingInvalid { reason: field })?;
    *cursor = end;
    Ok(field_bytes)
}

/// Compare what a mirror serves against what the manifest declared.
///
/// # Errors
///
/// A missing, extra, or altered asset, each named. The manifest is validated
/// first, so a reconciliation never reports a mirror problem for a manifest
/// that was never coherent.
pub fn reconcile_mirror(
    manifest: &ReleaseManifest,
    observed: &BTreeMap<String, [u8; 32]>,
) -> Result<(), ReleaseRefusal> {
    manifest.validate()?;

    for asset in &manifest.assets {
        let Some(seen) = observed.get(&asset.path) else {
            return Err(ReleaseRefusal::MirrorMissingAsset {
                path: asset.path.clone(),
            });
        };
        if *seen != asset.digest {
            return Err(ReleaseRefusal::MirrorDigestMismatch {
                path: asset.path.clone(),
                declared: hex(&asset.digest),
                observed: hex(seen),
            });
        }
    }

    let declared: BTreeSet<&str> = manifest
        .assets
        .iter()
        .map(|asset| asset.path.as_str())
        .collect();
    for path in observed.keys() {
        if !declared.contains(path.as_str()) {
            return Err(ReleaseRefusal::MirrorUndeclaredAsset { path: path.clone() });
        }
    }
    Ok(())
}

/// Publish a validated manifest.
///
/// # Errors
///
/// Always [`ReleaseRefusal::PublicationUnsupported`]. This is not a stub: the
/// DSR configuration states that `full` and `release` return exit 3 until real
/// conformance, fault, and native-artifact gates exist, and that this
/// repository must not publish a release manifest. §4 permits a subset whose
/// unsupported surface is a typed refusal; it forbids a publish path that
/// appears to work before the gates it depends on are real.
///
/// The manifest is still validated first, so a caller learns about a broken
/// asset contract now rather than on the day publication becomes available.
pub fn publish(manifest: &ReleaseManifest) -> Result<(), ReleaseRefusal> {
    manifest.validate()?;
    Err(ReleaseRefusal::PublicationUnsupported {
        missing_gate: "the FG-091 run_all.sh release gate and the native-artifact matrix",
    })
}

/// Pre-publication release gate requiring BOTH complete asset contract
/// validation AND a passing FG-090 compatibility ledger bound to the exact
/// pinned source commit before reaching the publication boundary
/// (`frankengit-p1rs`).
pub fn publish_with_compatibility_ledger(
    manifest: &ReleaseManifest,
    ledger: &CompatibilityLedger,
) -> Result<(), ReleaseRefusal> {
    manifest.validate_with_compatibility_ledger(ledger)?;
    publish(manifest)
}
