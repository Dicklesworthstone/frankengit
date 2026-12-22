//! OneNode assembly for portable cross-organization foreign evidence exchange
//! (`frankengit-root-doctrine-x2mv.4.68`, plan §34.8).
//!
//! Wires `fgit-exchange` directly into `OneNode`:
//! - `export_evidence_pack_in`: reads real canonical state (a committed workflow
//!   check or branch tip) from an upstream FrankenGit node, constructs an
//!   immutable `EvidenceRecord` with SHA-256 artifact commitment, and signs a
//!   portable `EvidenceExchangeBundle` with an identity-purpose `SecretKey`.
//! - `admit_evidence_exchange_policy_durable_in` / `read_evidence_exchange_policy_in`:
//!   manages the repository's canonical `EvidenceExchangePolicy` under
//!   `RepositoryAuthorityHead` CAS.
//! - `import_foreign_evidence_durable_in`: verifies signatures, origin history,
//!   claim/evidence ranks, artifact commitments, replay grades, and equivocation
//!   via `fgit-exchange`, refuses any attempt to satisfy a local required check,
//!   and persists verified foreign records canonically so protected-branch
//!   admission can enforce additional tightening requirements.

use std::fmt;
use std::fs::{self, OpenOptions};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU32, AtomicU64, Ordering};

use fgit_admission::merge::native::{evidence_exchange, workflow_checks};
use fgit_admission::{AdmissionContext, AdmissionLimits};
use fgit_authority::OutcomeLookup;
use fgit_claim::ClaimRank;
use fgit_codec::{
    CanonicalBody, CodecRefusal, DecodeLimits, Decoder, Encoder, decode_body, encode_body,
};
use fgit_crypto::{
    DetachedSignature, Digest, DigestAlgorithm, DigestBytes, Identity, KeyEpoch, KeyLifecycle,
    KeyScope, RootSecret, SecretKey, sha256_digest,
};
use fgit_evidence::{
    EvidenceArtifact, EvidenceContext, EvidenceRecord, EvidenceRecordBody, EvidenceSubject,
    EvidenceText, ReplayCompleteness,
};
use fgit_exchange::{
    ArtifactAvailability, ArtifactResolver, EquivocationDecision, EquivocationDetector,
    EvidenceExchangeBundle, ExchangeRefusal, ForeignEvidenceUse, ImportedEvidence,
    LocalEvidenceRequirement, OriginDescriptor, OriginSigner, OriginSigningKey, TrustDomain,
};
use fgit_forge::event::evidence_exchange::{
    EvidenceExchangePolicyCommand, EvidenceExchangePolicySnapshot, ForeignEvidenceId,
    MAX_FOREIGN_BUNDLE_FRAME_BYTES, NativeForeignEvidenceEvent, read_detached_signature,
    write_detached_signature,
};
use fgit_forge::event::workflow_check::{WorkflowCheckConclusion, WorkflowCheckId};
use fgit_types::{
    DecisionOutcome, DomainTag, EvidenceRecordId, GitOid, RefName, RefusalCode,
    RepositoryAuthorityHeadId, SchemaFamily, TxId,
};

use crate::treefs_workspace::native_merge::NodeNativeMergeProjection;
use crate::{
    LoopbackReceiveSession, NodeReceiveTransportRefusal, NodeRequestContext, OneNode,
    read_historical_ref_state_in,
};

fn checkpoint(request: &NodeRequestContext) -> Result<(), NodeReceiveTransportRefusal> {
    match crate::checkpoint_pack_context(request.authority()) {
        crate::PackContextCheckpoint::Live => Ok(()),
        crate::PackContextCheckpoint::Stopped {
            budget_exhaustion: Some(_),
        } => Err(NodeReceiveTransportRefusal::Admission(Box::new(
            fgit_admission::AdmissionError::AsyncProjectionUnavailable(
                RefusalCode::ResourceBudgetExceeded,
            ),
        ))),
        crate::PackContextCheckpoint::Stopped {
            budget_exhaustion: None,
        } => Err(NodeReceiveTransportRefusal::Admission(Box::new(
            fgit_admission::AdmissionError::AsyncProjectionUnavailable(
                RefusalCode::CancellationInProgress,
            ),
        ))),
    }
}

/// Largest single local artifact file read during evidence import verification.
pub const MAX_EVIDENCE_ARTIFACT_BYTES: usize = 16 * 1024 * 1024;
/// Largest portable evidence pack file read from disk.
pub const MAX_PORTABLE_PACK_BYTES: usize = MAX_FOREIGN_BUNDLE_FRAME_BYTES + 4096;

/// Canonical portable wire container carrying one signed `EvidenceExchangeBundle`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PortableEvidencePack {
    pub bundle_frame: Vec<u8>,
    pub signature: DetachedSignature,
}

impl PortableEvidencePack {
    #[must_use]
    pub fn from_bundle(bundle: &EvidenceExchangeBundle) -> Self {
        Self {
            bundle_frame: bundle.frame().to_vec(),
            signature: *bundle.signature(),
        }
    }

    #[must_use]
    pub fn to_bundle(&self) -> EvidenceExchangeBundle {
        EvidenceExchangeBundle::from_wire(self.bundle_frame.clone(), self.signature)
    }

    pub fn encode(&self) -> Result<Vec<u8>, CodecRefusal> {
        encode_body(self)
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, CodecRefusal> {
        if bytes.len() > MAX_PORTABLE_PACK_BYTES {
            return Err(CodecRefusal::LengthBoundExceeded {
                field: "portable_evidence_pack",
                observed: u64::try_from(bytes.len()).unwrap_or(u64::MAX),
                limit: u64::try_from(MAX_PORTABLE_PACK_BYTES).unwrap_or(u64::MAX),
            });
        }
        let limits = DecodeLimits {
            frame_bytes: MAX_PORTABLE_PACK_BYTES as u64,
            byte_string_bytes: MAX_FOREIGN_BUNDLE_FRAME_BYTES as u64,
            ..DecodeLimits::DEFAULT
        };
        let pack: Self = decode_body(bytes, limits)?;
        if encode_body(&pack)? != bytes {
            return Err(CodecRefusal::ValueUnrepresentable {
                field: "portable_evidence_pack.canonical",
                observed: 0,
                limit: 1,
            });
        }
        Ok(pack)
    }
}

impl CanonicalBody for PortableEvidencePack {
    const DOMAIN: DomainTag = DomainTag::from_static("frankengit/portable-evidence-pack/v1");
    const SCHEMA_FAMILY: SchemaFamily = SchemaFamily::from_static("portable-evidence-pack");
    const SCHEMA_MAJOR: u16 = 1;
    const SCHEMA_MINOR: u16 = 0;

    fn write_payload(&self, out: &mut Encoder) -> Result<(), CodecRefusal> {
        if self.bundle_frame.is_empty() || self.bundle_frame.len() > MAX_FOREIGN_BUNDLE_FRAME_BYTES
        {
            return Err(CodecRefusal::ValueUnrepresentable {
                field: "portable_evidence_pack.bundle_frame",
                observed: u64::try_from(self.bundle_frame.len()).unwrap_or(u64::MAX),
                limit: u64::try_from(MAX_FOREIGN_BUNDLE_FRAME_BYTES).unwrap_or(u64::MAX),
            });
        }
        out.write_bytes("portable_evidence_pack.bundle_frame", &self.bundle_frame)?;
        write_detached_signature(out, &self.signature)
    }

    fn read_payload(input: &mut Decoder<'_>) -> Result<Self, CodecRefusal> {
        let bundle_frame = input
            .read_bytes("portable_evidence_pack.bundle_frame")?
            .to_vec();
        if bundle_frame.is_empty() || bundle_frame.len() > MAX_FOREIGN_BUNDLE_FRAME_BYTES {
            return Err(CodecRefusal::LengthBoundExceeded {
                field: "portable_evidence_pack.bundle_frame",
                observed: u64::try_from(bundle_frame.len()).unwrap_or(u64::MAX),
                limit: u64::try_from(MAX_FOREIGN_BUNDLE_FRAME_BYTES).unwrap_or(u64::MAX),
            });
        }
        let signature = read_detached_signature(input)?;
        Ok(Self {
            bundle_frame,
            signature,
        })
    }
}

/// Bounded local filesystem [`ArtifactResolver`] verifying SHA-256 artifact
/// commitments from an operator-supplied directory without allowing path traversal
/// or symlink escapes.
pub struct LocalDirectoryArtifactResolver {
    root: Option<PathBuf>,
    verified_count: AtomicU32,
    verified_bytes: AtomicU64,
}

impl LocalDirectoryArtifactResolver {
    #[must_use]
    pub const fn new(root: Option<PathBuf>) -> Self {
        Self {
            root,
            verified_count: AtomicU32::new(0),
            verified_bytes: AtomicU64::new(0),
        }
    }

    #[must_use]
    pub fn verified_count(&self) -> u32 {
        self.verified_count.load(Ordering::Relaxed)
    }

    #[must_use]
    pub fn verified_bytes(&self) -> u64 {
        self.verified_bytes.load(Ordering::Relaxed)
    }
}

fn safe_artifact_filename(location: &str) -> Option<&str> {
    let raw = location.strip_prefix("artifact:").unwrap_or(location);
    if raw.is_empty() || raw.len() > 200 || raw.starts_with('.') {
        return None;
    }
    if !raw
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
    {
        return None;
    }
    Some(raw)
}

impl ArtifactResolver for LocalDirectoryArtifactResolver {
    fn resolve(&self, artifact: &EvidenceArtifact) -> ArtifactAvailability {
        let Some(root) = &self.root else {
            return ArtifactAvailability::Missing;
        };
        let Some(name) = safe_artifact_filename(artifact.location().as_str()) else {
            return ArtifactAvailability::Missing;
        };
        let path = root.join(name);
        let Ok(meta) = fs::symlink_metadata(&path) else {
            return ArtifactAvailability::Missing;
        };
        if !meta.file_type().is_file() || meta.len() > MAX_EVIDENCE_ARTIFACT_BYTES as u64 {
            return ArtifactAvailability::CommitmentMismatch;
        }
        let Ok(file) = crate::bounded_file::open_readonly(&path) else {
            return ArtifactAvailability::Missing;
        };
        let Ok(opened) = file.metadata() else {
            return ArtifactAvailability::Missing;
        };
        if !opened.is_file()
            || opened.len() > MAX_EVIDENCE_ARTIFACT_BYTES as u64
            || !crate::bounded_file::same_identity(&meta, &opened)
        {
            return ArtifactAvailability::CommitmentMismatch;
        }
        let mut bytes = Vec::new();
        if file
            .take((MAX_EVIDENCE_ARTIFACT_BYTES + 1) as u64)
            .read_to_end(&mut bytes)
            .is_err()
        {
            return ArtifactAvailability::Missing;
        }
        if bytes.len() > MAX_EVIDENCE_ARTIFACT_BYTES {
            return ArtifactAvailability::CommitmentMismatch;
        }
        if artifact.commitment().algorithm() != DigestAlgorithm::Sha256.id() {
            return ArtifactAvailability::CommitmentMismatch;
        }
        let actual = sha256_digest(&bytes);
        if artifact.commitment().bytes().as_bytes() == actual.as_slice() {
            self.verified_count.fetch_add(1, Ordering::Relaxed);
            self.verified_bytes
                .fetch_add(bytes.len() as u64, Ordering::Relaxed);
            ArtifactAvailability::Verified
        } else {
            ArtifactAvailability::CommitmentMismatch
        }
    }
}

/// Source on an upstream FrankenGit node from which an immutable evidence pack is exported.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum UpstreamEvidenceSource {
    /// Bind a specific committed canonical workflow check observation (must be `Success`).
    WorkflowCheckId(WorkflowCheckId),
    /// Bind the latest canonical workflow check observation matching `(branch, job)`
    /// for the branch's current canonical commit (must be `Success`).
    BranchWorkflowCheck { source_ref: RefName, job: String },
    /// Bind a committed branch tip directly (using its canonical commit coordinates).
    BranchTip { source_ref: RefName },
}

/// Parameters for exporting a signed `fgit-exchange` evidence pack from a live node.
#[derive(Clone, Debug)]
pub struct ExportEvidencePackRequest {
    pub trust_domain: TrustDomain,
    pub origin_signer: OriginSigner,
    pub key_epoch: KeyEpoch,
    pub root_secret: RootSecret,
    pub key_scope: String,
    pub claim_id: String,
    pub claim_scope: String,
    pub claim_rank: ClaimRank,
    pub evidence_rank: ClaimRank,
    pub replay_completeness: ReplayCompleteness,
    pub source: UpstreamEvidenceSource,
    pub supersedes: Option<EvidenceRecordId>,
    pub artifact_out_dir: Option<PathBuf>,
}

/// Receipt returned after exporting a signed portable evidence pack from an upstream node.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ExportedEvidencePack {
    pub pack: PortableEvidencePack,
    pub origin: OriginDescriptor,
    pub evidence_id: EvidenceRecordId,
    pub source_commit: GitOid,
    pub subject: EvidenceSubject,
    pub authority_head: RepositoryAuthorityHeadId,
    pub artifact_location: String,
    pub artifact_sha256: [u8; 32],
    pub artifact_bytes: u64,
}

/// Parameters for an external test service (without a FrankenGit store) to sign
/// a portable typed-subject `fgit-exchange` evidence pack.
#[derive(Clone, Debug)]
pub struct SignExternalEvidencePackRequest {
    pub trust_domain: TrustDomain,
    pub origin_signer: OriginSigner,
    pub key_epoch: KeyEpoch,
    pub root_secret: RootSecret,
    pub key_scope: String,
    pub claim_id: String,
    pub claim_scope: String,
    pub claim_rank: ClaimRank,
    pub evidence_rank: ClaimRank,
    pub replay_completeness: ReplayCompleteness,
    pub subject: EvidenceSubject,
    pub artifact_bytes: Vec<u8>,
    pub supersedes: Option<EvidenceRecordId>,
    pub artifact_out_dir: Option<PathBuf>,
}

/// Receipt returned after signing an external portable evidence pack.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SignedExternalEvidencePack {
    pub pack: PortableEvidencePack,
    pub origin: OriginDescriptor,
    pub evidence_id: EvidenceRecordId,
    pub subject: EvidenceSubject,
    pub artifact_location: String,
    pub artifact_sha256: [u8; 32],
    pub artifact_bytes: u64,
}

/// Parameters for verifying and importing a foreign evidence pack into a downstream node.
#[derive(Clone, Debug)]
pub struct ImportForeignEvidenceRequest {
    pub pack: PortableEvidencePack,
    pub artifact_dir: Option<PathBuf>,
    /// Optional minimum claim rank enforced at import time (in addition to branch rules).
    pub min_claim_rank: Option<ClaimRank>,
    /// Optional minimum recomputed replay completeness enforced at import time.
    pub min_replay_completeness: Option<ReplayCompleteness>,
    /// If set, the caller is attempting to use this foreign pack to satisfy a local
    /// required check. ALWAYS refused with [`EvidenceExchangeNodeRefusal::CannotSatisfyLocalCheck`].
    pub satisfy_local_check: Option<String>,
}

/// Receipt returned after canonically committing verified imported foreign evidence.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ImportedForeignEvidenceReceipt {
    pub tx_id: TxId,
    pub authority_head: RepositoryAuthorityHeadId,
    pub trust_domain: TrustDomain,
    pub origin_signer: OriginSigner,
    pub evidence_id: EvidenceRecordId,
    pub aggregate_id: ForeignEvidenceId,
    pub claim_id: String,
    pub claim_scope: String,
    pub claim_rank: ClaimRank,
    pub evidence_rank: ClaimRank,
    pub recomputed_replay_completeness: ReplayCompleteness,
    pub subject: Option<EvidenceSubject>,
    pub imported_at_unix: u64,
    pub verified_artifact_count: u32,
    pub verified_bytes: u64,
    pub added_tightening_requirements_satisfied: usize,
    pub total_tightening_requirements_satisfied: usize,
    pub local_checks_satisfied: usize,
}

/// Typed refusal returned by `OneNode` evidence-exchange operations.
#[derive(Debug)]
pub enum EvidenceExchangeNodeRefusal {
    InvalidInput(String),
    NoExchangePolicy,
    SourceRefMissing(String),
    SourceCheckMissing(String),
    SourceCheckNotSuccess {
        job: String,
        conclusion: String,
    },
    Exchange(Box<ExchangeRefusal>),
    ClaimRankDowngraded {
        required: ClaimRank,
        observed: ClaimRank,
    },
    ClaimRankExceedsSignerLimit {
        max_allowed: ClaimRank,
        observed: ClaimRank,
    },
    ReplayCompletenessInsufficient {
        required: ReplayCompleteness,
        observed: ReplayCompleteness,
    },
    ReplayGradeNotPermitted {
        observed: ReplayCompleteness,
    },
    CannotSatisfyLocalCheck {
        local_check: String,
    },
    EquivocationConflictDetected {
        superseded: Box<EvidenceRecordId>,
    },
    DuplicateRecord {
        evidence_id: Box<EvidenceRecordId>,
    },
    AdmissionRefused(RefusalCode),
    Transport(Box<NodeReceiveTransportRefusal>),
    Io(String),
}

impl EvidenceExchangeNodeRefusal {
    /// Stable machine-readable refusal cause token.
    #[must_use]
    pub fn refusal_cause(&self) -> &'static str {
        match self {
            Self::InvalidInput(_) => "invalid_input",
            Self::NoExchangePolicy => "evidence_exchange_policy_not_configured",
            Self::SourceRefMissing(_) => "source_ref_missing",
            Self::SourceCheckMissing(_) => "source_workflow_check_missing",
            Self::SourceCheckNotSuccess { .. } => "source_workflow_check_not_success",
            Self::Exchange(err) => match err.as_ref() {
                ExchangeRefusal::OriginUntrusted => "origin_untrusted",
                ExchangeRefusal::OriginHistoryMismatch => "origin_history_mismatch",
                ExchangeRefusal::Signature(_) => "signature_invalid",
                ExchangeRefusal::SignerPurposeMismatch => "signer_purpose_mismatch",
                ExchangeRefusal::SignerEpochUnknown => "signer_epoch_unknown",
                ExchangeRefusal::SignerEpochNotVerifiable => "signer_epoch_not_verifiable",
                ExchangeRefusal::SignerEpochNotIssuable => "signer_epoch_not_issuable",
                ExchangeRefusal::SignerKeyCommitmentMismatch => "signer_key_commitment_mismatch",
                ExchangeRefusal::ClaimRankLabelMismatch { .. } => "claim_rank_label_mismatch",
                ExchangeRefusal::EvidenceRankLabelMismatch { .. } => "evidence_rank_label_mismatch",
                ExchangeRefusal::ReplayGradeLabelMismatch { .. } => "replay_grade_label_mismatch",
                ExchangeRefusal::ArtifactCommitmentMismatch { .. } => {
                    "artifact_commitment_mismatch"
                }
                ExchangeRefusal::FrameNotCanonical => "frame_not_canonical",
                ExchangeRefusal::Evidence(_) => "evidence_record_invalid",
                ExchangeRefusal::Codec(_) => "exchange_codec_refusal",
                ExchangeRefusal::EquivocationPreviouslyObserved { .. } => {
                    "equivocation_previously_observed"
                }
                ExchangeRefusal::EquivocationDetectorFull { .. }
                | ExchangeRefusal::EquivocationDetectorByteLimit { .. } => {
                    "equivocation_detector_limit"
                }
                _ => "exchange_refusal",
            },
            Self::ClaimRankDowngraded { .. } => "claim_rank_downgraded",
            Self::ClaimRankExceedsSignerLimit { .. } => "claim_rank_exceeds_signer_limit",
            Self::ReplayCompletenessInsufficient { .. } => "replay_completeness_insufficient",
            Self::ReplayGradeNotPermitted { .. } => "replay_grade_not_permitted",
            Self::CannotSatisfyLocalCheck { .. } => "foreign_evidence_cannot_satisfy_local_check",
            Self::EquivocationConflictDetected { .. } => "equivocation_conflict_detected",
            Self::DuplicateRecord { .. } => "duplicate_foreign_evidence",
            Self::AdmissionRefused(_) => "admission_refused",
            Self::Transport(_) => "transport_refusal",
            Self::Io(_) => "io_error",
        }
    }
}

impl fmt::Display for EvidenceExchangeNodeRefusal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidInput(msg) => write!(f, "invalid evidence-exchange input: {msg}"),
            Self::NoExchangePolicy => f.write_str(
                "no canonical evidence-exchange policy is configured on this repository",
            ),
            Self::SourceRefMissing(r) => write!(f, "upstream source ref {r} does not exist"),
            Self::SourceCheckMissing(s) => {
                write!(f, "upstream workflow check {s} was not found")
            }
            Self::SourceCheckNotSuccess { job, conclusion } => {
                write!(
                    f,
                    "upstream workflow check {job:?} concluded {conclusion:?}, not Success"
                )
            }
            Self::Exchange(err) => write!(f, "foreign evidence verification refused: {err}"),
            Self::ClaimRankDowngraded { required, observed } => write!(
                f,
                "foreign evidence claim rank {observed} is weaker than required minimum {required}"
            ),
            Self::ClaimRankExceedsSignerLimit {
                max_allowed,
                observed,
            } => write!(
                f,
                "foreign evidence claim rank {observed} exceeds the policy signer ceiling {max_allowed}"
            ),
            Self::ReplayCompletenessInsufficient { required, observed } => write!(
                f,
                "foreign evidence recomputed replay completeness {observed:?} is weaker than required {required:?}"
            ),
            Self::ReplayGradeNotPermitted { observed } => write!(
                f,
                "foreign evidence recomputed replay completeness {observed:?} is not permitted by local import policy"
            ),
            Self::CannotSatisfyLocalCheck { local_check } => write!(
                f,
                "foreign evidence may only tighten local policy and cannot satisfy local required check {local_check:?}"
            ),
            Self::EquivocationConflictDetected { superseded } => write!(
                f,
                "foreign origin equivocated on superseded evidence record {superseded}"
            ),
            Self::DuplicateRecord { evidence_id } => {
                write!(
                    f,
                    "foreign evidence record {evidence_id} is already imported"
                )
            }
            Self::AdmissionRefused(code) => {
                write!(f, "canonical admission refused foreign evidence: {code:?}")
            }
            Self::Transport(err) => write!(f, "node transport refusal: {err}"),
            Self::Io(msg) => write!(f, "evidence artifact I/O error: {msg}"),
        }
    }
}

impl std::error::Error for EvidenceExchangeNodeRefusal {}

impl From<NodeReceiveTransportRefusal> for EvidenceExchangeNodeRefusal {
    fn from(value: NodeReceiveTransportRefusal) -> Self {
        Self::Transport(Box::new(value))
    }
}

impl From<ExchangeRefusal> for EvidenceExchangeNodeRefusal {
    fn from(value: ExchangeRefusal) -> Self {
        Self::Exchange(Box::new(value))
    }
}

/// Generate 32 fresh cryptographic bytes for an evidence-exchange origin [`RootSecret`].
#[must_use]
pub fn generate_origin_root_secret_bytes() -> [u8; 32] {
    let mut out = [0_u8; 32];
    out[..16].copy_from_slice(&std::random::random::<u128>(..).to_be_bytes());
    out[16..].copy_from_slice(&std::random::random::<u128>(..).to_be_bytes());
    out
}

/// Derive a deterministic origin identity signing key and matching active
/// [`OriginSigningKey`] entry from a 32-byte root secret, epoch, and scope.
#[must_use]
pub fn derive_origin_signing_key(
    root: &RootSecret,
    epoch: KeyEpoch,
    scope: &str,
) -> (SecretKey<Identity>, OriginSigningKey) {
    let key = SecretKey::<Identity>::derive(root, epoch, KeyScope::tenant(scope.as_bytes()));
    let entry = OriginSigningKey::new(
        key.id().epoch(),
        KeyLifecycle::Active,
        *key.id().commitment(),
        key.verifying_key(),
    );
    (key, entry)
}

/// Standalone external-service signer producing a portable typed-subject
/// `fgit-exchange` evidence pack without opening any FrankenGit store.
pub fn sign_external_evidence_pack(
    export: &SignExternalEvidencePackRequest,
) -> Result<SignedExternalEvidencePack, EvidenceExchangeNodeRefusal> {
    export
        .subject
        .validate()
        .map_err(|e| EvidenceExchangeNodeRefusal::InvalidInput(e.to_string()))?;
    if export.artifact_bytes.is_empty() || export.artifact_bytes.len() > MAX_EVIDENCE_ARTIFACT_BYTES
    {
        return Err(EvidenceExchangeNodeRefusal::InvalidInput(
            "artifact payload must be non-empty and within MAX_EVIDENCE_ARTIFACT_BYTES".into(),
        ));
    }

    let artifact_sha256 = sha256_digest(&export.artifact_bytes);
    let artifact_hex = hex_lower(&artifact_sha256);
    let artifact_filename = format!("evidence-{}.bin", &artifact_hex[..16]);
    let artifact_location = format!("artifact:{artifact_filename}");
    if let Some(dir) = &export.artifact_out_dir {
        fs::create_dir_all(dir)
            .map_err(|e| EvidenceExchangeNodeRefusal::Io(format!("create artifact dir: {e}")))?;
        write_artifact_file_atomic(&dir.join(&artifact_filename), &export.artifact_bytes)?;
    }

    let artifact = EvidenceArtifact::new(
        EvidenceText::parse("artifact_location", &artifact_location)
            .map_err(|e| EvidenceExchangeNodeRefusal::InvalidInput(e.to_string()))?,
        Digest::new(
            DigestAlgorithm::Sha256.id(),
            DigestBytes::try_new(&artifact_sha256)
                .map_err(|e| EvidenceExchangeNodeRefusal::InvalidInput(e.to_string()))?,
        ),
    );
    let source_input_tag = format!(
        "git:{}:{}",
        export.subject.repository_incarnation(),
        export.subject.commit_id()
    );
    let context = EvidenceContext::new(
        vec![
            EvidenceText::parse("source_input", &source_input_tag)
                .map_err(|e| EvidenceExchangeNodeRefusal::InvalidInput(e.to_string()))?,
        ],
        EvidenceText::parse("implementation", "fgit-external-signer@0.0.1")
            .map_err(|e| EvidenceExchangeNodeRefusal::InvalidInput(e.to_string()))?,
        EvidenceText::parse(
            "toolchain",
            &format!(
                "rust-{}",
                crate::storage_maintenance::compaction::pinned_toolchain_channel()
            ),
        )
        .map_err(|e| EvidenceExchangeNodeRefusal::InvalidInput(e.to_string()))?,
        EvidenceText::parse("selection_strata", "external-service-attestation")
            .map_err(|e| EvidenceExchangeNodeRefusal::InvalidInput(e.to_string()))?,
        EvidenceText::parse("exact_window", "external-observation")
            .map_err(|e| EvidenceExchangeNodeRefusal::InvalidInput(e.to_string()))?,
        EvidenceText::parse("policy_regime", "external-signed-v1_1")
            .map_err(|e| EvidenceExchangeNodeRefusal::InvalidInput(e.to_string()))?,
        vec![
            EvidenceText::parse("assumption", "external-signer-attested-subject")
                .map_err(|e| EvidenceExchangeNodeRefusal::InvalidInput(e.to_string()))?,
        ],
        EvidenceText::parse("verifier_class", "external-service")
            .map_err(|e| EvidenceExchangeNodeRefusal::InvalidInput(e.to_string()))?,
        vec![artifact],
        EvidenceText::parse("deterministic_fallback", "fail-closed")
            .map_err(|e| EvidenceExchangeNodeRefusal::InvalidInput(e.to_string()))?,
        export.replay_completeness,
        export.supersedes,
    )
    .map_err(|e| EvidenceExchangeNodeRefusal::InvalidInput(e.to_string()))?;

    let body = EvidenceRecordBody::new_with_subject(
        EvidenceText::parse("claim_id", &export.claim_id)
            .map_err(|e| EvidenceExchangeNodeRefusal::InvalidInput(e.to_string()))?,
        EvidenceText::parse("claim_scope", &export.claim_scope)
            .map_err(|e| EvidenceExchangeNodeRefusal::InvalidInput(e.to_string()))?,
        export.claim_rank,
        export.evidence_rank,
        context,
        export.subject,
    )
    .map_err(|e| EvidenceExchangeNodeRefusal::InvalidInput(e.to_string()))?;
    let record = EvidenceRecord::new(body)
        .map_err(|e| EvidenceExchangeNodeRefusal::InvalidInput(e.to_string()))?;
    let evidence_id = record.id();

    let (signing_key, key_entry) =
        derive_origin_signing_key(&export.root_secret, export.key_epoch, &export.key_scope);
    let origin = OriginDescriptor::new(
        export.trust_domain.clone(),
        export.origin_signer.clone(),
        vec![key_entry],
    )?;
    let bundle = EvidenceExchangeBundle::export(origin.clone(), vec![record], &signing_key)?;
    let pack = PortableEvidencePack::from_bundle(&bundle);

    Ok(SignedExternalEvidencePack {
        pack,
        origin,
        evidence_id,
        subject: export.subject,
        artifact_location,
        artifact_sha256,
        artifact_bytes: export.artifact_bytes.len() as u64,
    })
}

impl OneNode {
    /// Install or replace this repository's canonical `EvidenceExchangePolicy`
    /// via `RepositoryAuthorityHead` CAS.
    pub async fn admit_evidence_exchange_policy_durable_in(
        &self,
        request: &NodeRequestContext,
        session: &LoopbackReceiveSession,
        command: &EvidenceExchangePolicyCommand,
        limits: AdmissionLimits,
    ) -> Result<(TxId, fgit_authority::TerminalOutcome), NodeReceiveTransportRefusal> {
        let authenticated = session
            .authenticated_session()
            .ok_or(NodeReceiveTransportRefusal::Unauthenticated)?;
        let context = AdmissionContext {
            head_key: self.head_key.clone(),
            tenant_id: self.tenant_id,
            repository_id: self.repository_id,
            principal_id: authenticated.principal_id(),
            idempotency_key: authenticated.client_idempotency_key().clone(),
            object_format: self.object_format,
        };
        let (_, attempt) = evidence_exchange::policy_proposal(&context, command)
            .map_err(|e| NodeReceiveTransportRefusal::Admission(Box::new(e)))?;
        let tx = attempt
            .derive()
            .map_err(|e| NodeReceiveTransportRefusal::Admission(Box::new(e.into())))?
            .0;
        checkpoint(request)?;
        if let OutcomeLookup::Decided(outcome) = self
            .resolve_outcome_checkpointed_in(request, tx)
            .await
            .map_err(|e| NodeReceiveTransportRefusal::Admission(Box::new(e.into())))?
        {
            fgit_authority::seal_request_async(&self.authority, request.authority(), &attempt)
                .await
                .map_err(|e| NodeReceiveTransportRefusal::Admission(Box::new(e.into())))?;
            return Ok((tx, outcome));
        }
        self.receive_publication_admitted()?;
        self.push_quota.evaluate(&context.principal_id)?;
        let projection = NodeNativeMergeProjection::metadata(self, &context, authenticated)
            .map_err(|e| NodeReceiveTransportRefusal::Admission(Box::new(e)))?;
        let terminal = Box::pin(evidence_exchange::admit_evidence_exchange_policy_async(
            &self.authority,
            request.authority(),
            &context,
            command,
            limits,
            &projection,
        ))
        .await
        .map_err(|e| NodeReceiveTransportRefusal::Admission(Box::new(e)))?;
        Ok((tx, terminal))
    }

    /// Read this repository's current canonical `EvidenceExchangePolicySnapshot`.
    pub async fn read_evidence_exchange_policy_in(
        &self,
        request: &NodeRequestContext,
    ) -> Result<Option<EvidenceExchangePolicySnapshot>, NodeReceiveTransportRefusal> {
        let basis = self.select_head_basis_in(request, None).await?;
        evidence_exchange::read_policy_at(&self.authority, request.authority(), &basis, &|| {
            checkpoint(request).is_err()
        })
        .await
        .map_err(|e| NodeReceiveTransportRefusal::Admission(Box::new(e)))
    }

    /// Read the complete canonical `EvidenceExchangePolicy` revision history
    /// (every version with its authenticated author).
    pub async fn read_evidence_exchange_policy_history_in(
        &self,
        request: &NodeRequestContext,
    ) -> Result<Vec<EvidenceExchangePolicySnapshot>, NodeReceiveTransportRefusal> {
        let basis = self.select_head_basis_in(request, None).await?;
        evidence_exchange::read_policy_history_at(
            &self.authority,
            request.authority(),
            &basis,
            &|| checkpoint(request).is_err(),
        )
        .await
        .map_err(|e| NodeReceiveTransportRefusal::Admission(Box::new(e)))
    }

    /// List all canonically imported foreign evidence records at the current head.
    pub async fn list_imported_foreign_evidence_in(
        &self,
        request: &NodeRequestContext,
    ) -> Result<Vec<NativeForeignEvidenceEvent>, NodeReceiveTransportRefusal> {
        let basis = self.select_head_basis_in(request, None).await?;
        evidence_exchange::list_imported_evidence_at(
            &self.authority,
            request.authority(),
            &basis,
            &|| checkpoint(request).is_err(),
        )
        .await
        .map_err(|e| NodeReceiveTransportRefusal::Admission(Box::new(e)))
    }

    /// Export a signed portable `fgit-exchange` evidence pack from real canonical
    /// state on this upstream FrankenGit node (either a committed `Success` workflow
    /// check observation or a committed branch tip).
    pub async fn export_evidence_pack_in(
        &self,
        request: &NodeRequestContext,
        export: &ExportEvidencePackRequest,
    ) -> Result<ExportedEvidencePack, EvidenceExchangeNodeRefusal> {
        let basis = self.select_head_basis_in(request, None).await?;
        let cancelled = || checkpoint(request).is_err();

        let (source_commit, source_input_tag, selection_strata, verifier_class, artifact_bytes): (
            GitOid,
            String,
            String,
            String,
            Vec<u8>,
        ) = match &export.source {
            UpstreamEvidenceSource::WorkflowCheckId(check_id) => {
                let Some(obs) = workflow_checks::read_at(
                    &self.authority,
                    request.authority(),
                    &basis,
                    *check_id,
                    &cancelled,
                )
                .await
                .map_err(|e| NodeReceiveTransportRefusal::Admission(Box::new(e)))?
                else {
                    return Err(EvidenceExchangeNodeRefusal::SourceCheckMissing(
                        check_id.to_string(),
                    ));
                };
                if obs.record.conclusion != WorkflowCheckConclusion::Success {
                    return Err(EvidenceExchangeNodeRefusal::SourceCheckNotSuccess {
                        job: obs.record.job,
                        conclusion: format!("{:?}", obs.record.conclusion),
                    });
                }
                (
                    obs.record.source_commit,
                    format!("git:{}:{}", self.repository_id, obs.record.source_commit),
                    format!("workflow-check:{}", obs.record.job),
                    "upstream-trusted-workflow".to_owned(),
                    obs.record.evidence,
                )
            }
            UpstreamEvidenceSource::BranchWorkflowCheck { source_ref, job } => {
                let ref_state = read_historical_ref_state_in(
                    &self.authority,
                    request.authority(),
                    self.repository_id,
                    basis.body(),
                )
                .await
                .map_err(|e| {
                    EvidenceExchangeNodeRefusal::InvalidInput(format!(
                        "failed to read canonical ref state: {e}"
                    ))
                })?;
                let Some(tip) = ref_state.refs().get(source_ref).copied() else {
                    return Err(EvidenceExchangeNodeRefusal::SourceRefMissing(
                        String::from_utf8_lossy(source_ref.as_bytes()).into_owned(),
                    ));
                };
                let Some(obs) = evidence_exchange::find_branch_workflow_check_at(
                    &self.authority,
                    request.authority(),
                    &basis,
                    source_ref,
                    tip,
                    job,
                    &cancelled,
                )
                .await
                .map_err(|e| NodeReceiveTransportRefusal::Admission(Box::new(e)))?
                else {
                    return Err(EvidenceExchangeNodeRefusal::SourceCheckMissing(format!(
                        "{}:{}",
                        String::from_utf8_lossy(source_ref.as_bytes()),
                        job
                    )));
                };
                if obs.record.conclusion != WorkflowCheckConclusion::Success {
                    return Err(EvidenceExchangeNodeRefusal::SourceCheckNotSuccess {
                        job: obs.record.job,
                        conclusion: format!("{:?}", obs.record.conclusion),
                    });
                }
                (
                    tip,
                    format!("git:{}:{tip}", self.repository_id),
                    format!("workflow-check:{job}"),
                    "upstream-trusted-workflow".to_owned(),
                    obs.record.evidence,
                )
            }
            UpstreamEvidenceSource::BranchTip { source_ref } => {
                let ref_state = read_historical_ref_state_in(
                    &self.authority,
                    request.authority(),
                    self.repository_id,
                    basis.body(),
                )
                .await
                .map_err(|e| {
                    EvidenceExchangeNodeRefusal::InvalidInput(format!(
                        "failed to read canonical ref state: {e}"
                    ))
                })?;
                let Some(tip) = ref_state.refs().get(source_ref).copied() else {
                    return Err(EvidenceExchangeNodeRefusal::SourceRefMissing(
                        String::from_utf8_lossy(source_ref.as_bytes()).into_owned(),
                    ));
                };
                let payload = format!(
                    "frankengit-upstream-ref-evidence-v1\nrepository={}\nhead={}\ngeneration={}\nref={}\ncommit={}\n",
                    self.repository_id,
                    basis.id(),
                    basis.body().generation.get(),
                    String::from_utf8_lossy(source_ref.as_bytes()),
                    tip,
                )
                .into_bytes();
                (
                    tip,
                    format!("git:{}:{tip}", self.repository_id),
                    "upstream-canonical-ref".to_owned(),
                    "upstream-authority-head".to_owned(),
                    payload,
                )
            }
        };

        let artifact_sha256 = sha256_digest(&artifact_bytes);
        let artifact_hex = hex_lower(&artifact_sha256);
        let artifact_filename = format!("evidence-{}.bin", &artifact_hex[..16]);
        let artifact_location = format!("artifact:{artifact_filename}");
        if let Some(dir) = &export.artifact_out_dir {
            fs::create_dir_all(dir).map_err(|e| {
                EvidenceExchangeNodeRefusal::Io(format!("create artifact dir: {e}"))
            })?;
            write_artifact_file_atomic(&dir.join(&artifact_filename), &artifact_bytes)?;
        }

        let artifact = EvidenceArtifact::new(
            EvidenceText::parse("artifact_location", &artifact_location)
                .map_err(|e| EvidenceExchangeNodeRefusal::InvalidInput(e.to_string()))?,
            Digest::new(
                DigestAlgorithm::Sha256.id(),
                DigestBytes::try_new(&artifact_sha256)
                    .map_err(|e| EvidenceExchangeNodeRefusal::InvalidInput(e.to_string()))?,
            ),
        );

        let context = EvidenceContext::new(
            vec![
                EvidenceText::parse("source_input", &source_input_tag)
                    .map_err(|e| EvidenceExchangeNodeRefusal::InvalidInput(e.to_string()))?,
            ],
            EvidenceText::parse("implementation", "fgit-node@0.0.1")
                .map_err(|e| EvidenceExchangeNodeRefusal::InvalidInput(e.to_string()))?,
            EvidenceText::parse(
                "toolchain",
                &format!(
                    "rust-{}",
                    crate::storage_maintenance::compaction::pinned_toolchain_channel()
                ),
            )
            .map_err(|e| EvidenceExchangeNodeRefusal::InvalidInput(e.to_string()))?,
            EvidenceText::parse("selection_strata", &selection_strata)
                .map_err(|e| EvidenceExchangeNodeRefusal::InvalidInput(e.to_string()))?,
            EvidenceText::parse(
                "exact_window",
                &format!("head-gen:{}", basis.body().generation.get()),
            )
            .map_err(|e| EvidenceExchangeNodeRefusal::InvalidInput(e.to_string()))?,
            EvidenceText::parse(
                "policy_regime",
                &format!("policy-epoch:{}", basis.body().policy_epoch.get()),
            )
            .map_err(|e| EvidenceExchangeNodeRefusal::InvalidInput(e.to_string()))?,
            vec![
                EvidenceText::parse("assumption", "upstream-authority-head-verified")
                    .map_err(|e| EvidenceExchangeNodeRefusal::InvalidInput(e.to_string()))?,
            ],
            EvidenceText::parse("verifier_class", &verifier_class)
                .map_err(|e| EvidenceExchangeNodeRefusal::InvalidInput(e.to_string()))?,
            vec![artifact],
            EvidenceText::parse("deterministic_fallback", "fail-closed")
                .map_err(|e| EvidenceExchangeNodeRefusal::InvalidInput(e.to_string()))?,
            export.replay_completeness,
            export.supersedes,
        )
        .map_err(|e| EvidenceExchangeNodeRefusal::InvalidInput(e.to_string()))?;

        let source_tree_id = {
            let verified_commit = self.read_git_object(source_commit).map_err(|e| {
                EvidenceExchangeNodeRefusal::InvalidInput(format!(
                    "failed to read commit {source_commit} for typed subject tree: {e}"
                ))
            })?;
            let mut parse_limits = fgit_git_object::ParseLimits::default();
            parse_limits.tree_reference_bytes = self.object_format.digest_len();
            let parsed_commit = fgit_git_object::parse_commit(
                verified_commit.payload(),
                fgit_git_object::AcceptanceProfile::GitCompatibleImport,
                &parse_limits,
            )
            .map_err(|e| {
                EvidenceExchangeNodeRefusal::InvalidInput(format!(
                    "failed to parse commit {source_commit}: {e}"
                ))
            })?;
            parsed_commit
                .tree_reference()
                .and_then(|bytes| std::str::from_utf8(bytes).ok())
                .and_then(|text| {
                    GitOid::from_hex(self.object_format, &text.to_ascii_lowercase()).ok()
                })
                .ok_or_else(|| {
                    EvidenceExchangeNodeRefusal::InvalidInput(format!(
                        "commit {source_commit} missing valid tree reference"
                    ))
                })?
        };
        let subject = EvidenceSubject::new(
            self.repository_incarnation_id(),
            self.object_format,
            source_commit,
            Some(source_tree_id),
        )
        .map_err(|e| EvidenceExchangeNodeRefusal::InvalidInput(e.to_string()))?;

        let body = EvidenceRecordBody::new_with_subject(
            EvidenceText::parse("claim_id", &export.claim_id)
                .map_err(|e| EvidenceExchangeNodeRefusal::InvalidInput(e.to_string()))?,
            EvidenceText::parse("claim_scope", &export.claim_scope)
                .map_err(|e| EvidenceExchangeNodeRefusal::InvalidInput(e.to_string()))?,
            export.claim_rank,
            export.evidence_rank,
            context,
            subject,
        )
        .map_err(|e| EvidenceExchangeNodeRefusal::InvalidInput(e.to_string()))?;
        let record = EvidenceRecord::new(body)
            .map_err(|e| EvidenceExchangeNodeRefusal::InvalidInput(e.to_string()))?;
        let evidence_id = record.id();

        let (signing_key, key_entry) =
            derive_origin_signing_key(&export.root_secret, export.key_epoch, &export.key_scope);
        let origin = OriginDescriptor::new(
            export.trust_domain.clone(),
            export.origin_signer.clone(),
            vec![key_entry],
        )?;
        let bundle = EvidenceExchangeBundle::export(origin.clone(), vec![record], &signing_key)?;
        let pack = PortableEvidencePack::from_bundle(&bundle);

        Ok(ExportedEvidencePack {
            pack,
            origin,
            evidence_id,
            source_commit,
            subject,
            authority_head: basis.id(),
            artifact_location,
            artifact_sha256,
            artifact_bytes: artifact_bytes.len() as u64,
        })
    }

    /// Independently verify a portable foreign evidence pack through `fgit-exchange`,
    /// refuse forged / downgraded / equivocating / local-check-bypass attempts, and
    /// persist verified records canonically via `RepositoryAuthorityHead` CAS.
    pub async fn import_foreign_evidence_durable_in(
        &self,
        request: &NodeRequestContext,
        session: &LoopbackReceiveSession,
        import: &ImportForeignEvidenceRequest,
        limits: AdmissionLimits,
    ) -> Result<ImportedForeignEvidenceReceipt, EvidenceExchangeNodeRefusal> {
        let authenticated = session
            .authenticated_session()
            .ok_or(NodeReceiveTransportRefusal::Unauthenticated)?;
        let Some(policy_snapshot) = self.read_evidence_exchange_policy_in(request).await? else {
            return Err(EvidenceExchangeNodeRefusal::NoExchangePolicy);
        };
        let import_policy = policy_snapshot.policy.to_import_policy()?;

        let existing = self.list_imported_foreign_evidence_in(request).await?;
        let before_satisfied =
            evidence_exchange::evaluate_satisfied_requirements(&policy_snapshot.policy, &existing);

        // Seed equivocation detector from already-committed foreign evidence records.
        let mut detector = EquivocationDetector::new();
        struct PriorResolved;
        impl ArtifactResolver for PriorResolved {
            fn resolve(&self, _: &EvidenceArtifact) -> ArtifactAvailability {
                ArtifactAvailability::Verified
            }
        }
        for prior in &existing {
            let prior_bundle = prior.bundle();
            let _ = prior_bundle.import_with_equivocation_detector(
                &import_policy,
                &PriorResolved,
                DecodeLimits::DEFAULT,
                &mut detector,
            );
        }

        let resolver = LocalDirectoryArtifactResolver::new(import.artifact_dir.clone());
        let bundle = import.pack.to_bundle();
        let decisions = bundle.import_with_equivocation_detector(
            &import_policy,
            &resolver,
            DecodeLimits::DEFAULT,
            &mut detector,
        )?;

        let mut accepted: Vec<(ImportedEvidence, bool)> = Vec::new();
        for decision in decisions {
            match decision {
                EquivocationDecision::Accepted(item) => accepted.push((item, false)),
                EquivocationDecision::Duplicate(item) => accepted.push((item, true)),
                EquivocationDecision::Conflict(conflict) => {
                    return Err(EvidenceExchangeNodeRefusal::EquivocationConflictDetected {
                        superseded: Box::new(conflict.superseded()),
                    });
                }
            }
        }
        let [(imported, was_duplicate)] = accepted.as_slice() else {
            return Err(EvidenceExchangeNodeRefusal::InvalidInput(format!(
                "expected exactly 1 evidence record in portable pack, found {}",
                accepted.len()
            )));
        };
        let was_duplicate = *was_duplicate;

        // Explicit local-check satisfaction attempt MUST always fail closed via
        // `fgit_exchange::ImportedEvidence::local_use(..., local_evidence_required: true)`.
        if let Some(local_check) = &import.satisfy_local_check {
            let local_req = LocalEvidenceRequirement::new(
                import.min_claim_rank.unwrap_or(ClaimRank::Benchmark),
                import
                    .min_replay_completeness
                    .unwrap_or(ReplayCompleteness::AuditOnly),
                true,
            );
            let verdict = imported.local_use(&import_policy, local_req);
            debug_assert_eq!(verdict, ForeignEvidenceUse::SupplementalOnly);
            if verdict != ForeignEvidenceUse::MaySatisfy {
                return Err(EvidenceExchangeNodeRefusal::CannotSatisfyLocalCheck {
                    local_check: local_check.clone(),
                });
            }
        }

        let body = imported.record().body();
        let signer_max = policy_snapshot
            .policy
            .max_rank_for(imported.origin().trust_domain(), imported.origin().signer());
        if body.context().supersedes().is_none() && !signer_max.justifies(body.claim_rank()) {
            return Err(EvidenceExchangeNodeRefusal::ClaimRankExceedsSignerLimit {
                max_allowed: signer_max,
                observed: body.claim_rank(),
            });
        }
        if let Some(min_claim) = import.min_claim_rank
            && !body.claim_rank().justifies(min_claim)
        {
            return Err(EvidenceExchangeNodeRefusal::ClaimRankDowngraded {
                required: min_claim,
                observed: body.claim_rank(),
            });
        }
        let recomputed_replay = imported.replay_completeness();
        // A weaker superseding record from a trusted origin MUST be importable
        // so it can invalidate its stronger predecessor (Deliverable 5 / AC 10).
        if body.context().supersedes().is_none()
            && !policy_snapshot
                .policy
                .permitted_replay_grades
                .contains(&recomputed_replay)
        {
            return Err(EvidenceExchangeNodeRefusal::ReplayGradeNotPermitted {
                observed: recomputed_replay,
            });
        }
        if let Some(min_replay) = import.min_replay_completeness
            && !replay_at_least(recomputed_replay, min_replay)
        {
            return Err(
                EvidenceExchangeNodeRefusal::ReplayCompletenessInsufficient {
                    required: min_replay,
                    observed: recomputed_replay,
                },
            );
        }

        let verified_artifact_count = resolver.verified_count();
        let verified_bytes =
            (import.pack.bundle_frame.len() as u64).saturating_add(resolver.verified_bytes());
        let expected_agg_id = ForeignEvidenceId::from_record_id(imported.record().id());
        // Preserve the original authority-stamped timestamp when recovering a
        // committed import across a clock boundary with the same idempotency key.
        let imported_at_unix = existing
            .iter()
            .find(|ev| ev.aggregate_id() == expected_agg_id)
            .map_or_else(evidence_exchange::current_authority_unix_seconds, |prior| {
                prior.imported_at_unix
            });

        let record_event = NativeForeignEvidenceEvent {
            actor: authenticated.principal_id(),
            evidence_id: imported.record().id(),
            trust_domain: imported.origin().trust_domain().clone(),
            origin_signer: imported.origin().signer().clone(),
            claim_id: body.claim_id().as_str().to_owned(),
            claim_scope: body.claim_scope().as_str().to_owned(),
            claim_rank: body.claim_rank(),
            evidence_rank: body.evidence_rank(),
            recomputed_replay_completeness: recomputed_replay,
            supersedes: body.context().supersedes(),
            bundle_frame: import.pack.bundle_frame.clone(),
            signature: import.pack.signature,
            verified_artifact_count,
            verified_bytes,
            subject: body.subject(),
            imported_at_unix,
        };
        let aggregate_id = record_event.aggregate_id();

        let context = AdmissionContext {
            head_key: self.head_key.clone(),
            tenant_id: self.tenant_id,
            repository_id: self.repository_id,
            principal_id: authenticated.principal_id(),
            idempotency_key: authenticated.client_idempotency_key().clone(),
            object_format: self.object_format,
        };
        let (_, attempt) = evidence_exchange::foreign_evidence_proposal(&context, &record_event)
            .map_err(|e| NodeReceiveTransportRefusal::Admission(Box::new(e)))?;
        let tx_id = attempt
            .derive()
            .map_err(|e| NodeReceiveTransportRefusal::Admission(Box::new(e.into())))?
            .0;
        checkpoint(request)?;

        let outcome = if let OutcomeLookup::Decided(existing_outcome) = self
            .resolve_outcome_checkpointed_in(request, tx_id)
            .await
            .map_err(|e| NodeReceiveTransportRefusal::Admission(Box::new(e.into())))?
        {
            fgit_authority::seal_request_async(&self.authority, request.authority(), &attempt)
                .await
                .map_err(|e| NodeReceiveTransportRefusal::Admission(Box::new(e.into())))?;
            existing_outcome
        } else {
            if was_duplicate || existing.iter().any(|ev| ev.aggregate_id() == aggregate_id) {
                return Err(EvidenceExchangeNodeRefusal::DuplicateRecord {
                    evidence_id: Box::new(record_event.evidence_id),
                });
            }
            self.receive_publication_admitted()?;
            self.push_quota.evaluate(&context.principal_id)?;
            let projection = NodeNativeMergeProjection::metadata(self, &context, authenticated)
                .map_err(|e| NodeReceiveTransportRefusal::Admission(Box::new(e)))?;
            Box::pin(evidence_exchange::admit_foreign_evidence_async(
                &self.authority,
                request.authority(),
                &context,
                &record_event,
                &resolver,
                limits,
                &projection,
            ))
            .await
            .map_err(|e| NodeReceiveTransportRefusal::Admission(Box::new(e)))?
        };

        match outcome.outcome {
            DecisionOutcome::Committed { .. } => {}
            DecisionOutcome::Refused { code, .. } => {
                return Err(EvidenceExchangeNodeRefusal::AdmissionRefused(code));
            }
        }
        let authority_head = self.select_head_basis_in(request, None).await?.id();

        let after_records = self.list_imported_foreign_evidence_in(request).await?;
        let after_satisfied = evidence_exchange::evaluate_satisfied_requirements(
            &policy_snapshot.policy,
            &after_records,
        );
        let added = after_satisfied.difference(&before_satisfied).count();

        Ok(ImportedForeignEvidenceReceipt {
            tx_id,
            authority_head,
            trust_domain: record_event.trust_domain,
            origin_signer: record_event.origin_signer,
            evidence_id: record_event.evidence_id,
            aggregate_id,
            claim_id: record_event.claim_id,
            claim_scope: record_event.claim_scope,
            claim_rank: record_event.claim_rank,
            evidence_rank: record_event.evidence_rank,
            recomputed_replay_completeness: record_event.recomputed_replay_completeness,
            subject: record_event.subject,
            imported_at_unix: record_event.imported_at_unix,
            verified_artifact_count: record_event.verified_artifact_count,
            verified_bytes: record_event.verified_bytes,
            added_tightening_requirements_satisfied: added,
            total_tightening_requirements_satisfied: after_satisfied.len(),
            local_checks_satisfied: 0,
        })
    }
}

fn write_artifact_file_atomic(
    path: &Path,
    bytes: &[u8],
) -> Result<(), EvidenceExchangeNodeRefusal> {
    static NEXT_TMP: AtomicU64 = AtomicU64::new(0);
    let parent = path.parent().ok_or_else(|| {
        EvidenceExchangeNodeRefusal::Io("artifact output path has no parent directory".into())
    })?;
    let name = path
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or_else(|| EvidenceExchangeNodeRefusal::Io("invalid artifact filename".into()))?;
    let seq = NEXT_TMP.fetch_add(1, Ordering::Relaxed);
    let tmp = parent.join(format!(".{name}.tmp.{}.{seq}", std::process::id()));
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&tmp)
        .map_err(|e| EvidenceExchangeNodeRefusal::Io(format!("create artifact tmp: {e}")))?;
    if let Err(e) = file.write_all(bytes).and_then(|()| file.sync_all()) {
        let _ = fs::remove_file(&tmp);
        return Err(EvidenceExchangeNodeRefusal::Io(format!(
            "write artifact tmp: {e}"
        )));
    }
    drop(file);
    if let Err(e) = fs::rename(&tmp, path) {
        let _ = fs::remove_file(&tmp);
        return Err(EvidenceExchangeNodeRefusal::Io(format!(
            "rename artifact: {e}"
        )));
    }
    Ok(())
}

fn hex_lower(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(char::from(HEX[usize::from(b >> 4)]));
        out.push(char::from(HEX[usize::from(b & 0x0f)]));
    }
    out
}

const fn replay_at_least(actual: ReplayCompleteness, required: ReplayCompleteness) -> bool {
    replay_strength(actual) >= replay_strength(required)
}

const fn replay_strength(grade: ReplayCompleteness) -> u8 {
    match grade {
        ReplayCompleteness::Replayable => 3,
        ReplayCompleteness::Structural => 2,
        ReplayCompleteness::VerifiableIfSupplied => 1,
        ReplayCompleteness::AuditOnly => 0,
    }
}
