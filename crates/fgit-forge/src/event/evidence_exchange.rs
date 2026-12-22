//! Canonical foreign-evidence import policy and verified foreign-evidence records
//! (`frankengit-root-doctrine-x2mv.4.68`, plan §34.8).
//!
//! Foreign evidence is verified through `fgit_exchange` against the repository's
//! locally configured trust policy and stored under its own immutable canonical
//! aggregate (`AggregateId::ForeignEvidence`). Branch requirements configured in
//! `EvidenceExchangePolicy` ONLY tighten protected-branch admission — imported
//! foreign evidence can never satisfy or bypass a local required workflow check.

use core::fmt;

use fgit_claim::ClaimRank;
use fgit_codec::{CodecRefusal, Decoder, Encoder};
use fgit_crypto::{
    DetachedSignature, KeyEpoch, KeyLifecycle, KeyPurpose, PUBLIC_KEY_BYTES, SIGNATURE_BYTES,
    TAG_BYTES, VerifyingKey, sha256_digest,
};
use fgit_evidence::{EvidenceSubject, EvidenceText, ReplayCompleteness};
use fgit_exchange::{
    EvidenceExchangeBundle, ExchangeRefusal, ImportPolicy, LocalEvidenceRequirement,
    OriginDescriptor, OriginSigner, OriginSigningKey, ReplayGradePolicy, TrustDomain,
};
use fgit_types::{
    EvidenceRecordId, GitHashAlgorithm, GitOid, PrincipalId, RefName, RefusalCode,
    RepositoryIncarnationId,
};

use super::{ForgeEvent, ForgeEventPayload, invalid_native};
use crate::aggregate::{AggregateId, AggregateVersion, ExpectedVersion};

/// Maximum number of configured trusted foreign origins in one repository policy.
pub const MAX_TRUSTED_ORIGINS: usize = 32;
/// Maximum number of additional foreign-evidence branch tightening rules in one policy.
pub const MAX_BRANCH_FOREIGN_REQUIREMENTS: usize = 64;
/// Maximum canonical `EvidenceExchangeBundle` frame bytes persisted inside one import event.
pub const MAX_FOREIGN_BUNDLE_FRAME_BYTES: usize = 2 * 1024 * 1024;
/// Maximum `claim_id` / `claim_scope` UTF-8 bytes in policy and imported records.
pub const MAX_EVIDENCE_SELECTOR_BYTES: usize = fgit_evidence::MAX_EVIDENCE_TEXT_BYTES;

const FOREIGN_EVIDENCE_ID_DOMAIN: &[u8] = b"frankengit/foreign-evidence-aggregate/v1\0";
const ALPHABET: &[u8; 32] = b"0123456789abcdefghijklmnopqrstuv";

/// Full 256-bit canonical aggregate identifier derived deterministically from one
/// immutable [`EvidenceRecordId`]. Formats as `fev/<52-char base32>` (56 bytes),
/// fitting the 64-byte `ForgeEntityId` ASCII-slug contract losslessly.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub struct ForeignEvidenceId([u8; 32]);

impl ForeignEvidenceId {
    #[must_use]
    pub const fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }

    /// Deterministically derive the aggregate ID from an immutable `EvidenceRecordId`.
    #[must_use]
    pub fn from_record_id(record_id: EvidenceRecordId) -> Self {
        let internal = record_id.as_internal_object_id();
        let digest = internal.digest().as_bytes();
        let mut preimage =
            Vec::with_capacity(FOREIGN_EVIDENCE_ID_DOMAIN.len() + 2 + 4 + 4 + digest.len());
        preimage.extend_from_slice(FOREIGN_EVIDENCE_ID_DOMAIN);
        preimage.extend_from_slice(&internal.algorithm().code_point().to_le_bytes());
        preimage.extend_from_slice(&internal.codec_version().major().to_le_bytes());
        preimage.extend_from_slice(&internal.codec_version().minor().to_le_bytes());
        preimage.extend_from_slice(&(digest.len() as u32).to_le_bytes());
        preimage.extend_from_slice(digest);
        Self(sha256_digest(&preimage))
    }

    /// Decode exactly the spelling emitted by `Display`.
    #[must_use]
    pub fn from_label(label: &str) -> Option<Self> {
        let encoded = label.strip_prefix("fev/")?.as_bytes();
        if encoded.len() != 52 {
            return None;
        }
        let mut result = [0_u8; 32];
        for (index, &byte) in encoded.iter().enumerate() {
            let value = ALPHABET.iter().position(|candidate| *candidate == byte)?;
            for shift in 0..5 {
                let bit_index = index * 5 + shift;
                let bit = (value >> (4 - shift)) & 1;
                if bit_index >= 256 {
                    if bit != 0 {
                        return None;
                    }
                } else {
                    result[bit_index / 8] |= u8::try_from(bit).ok()? << (7 - bit_index % 8);
                }
            }
        }
        Some(Self(result))
    }
}

impl fmt::Display for ForeignEvidenceId {
    fn fmt(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
        out.write_str("fev/")?;
        for index in 0..52 {
            let mut value = 0usize;
            for shift in 0..5 {
                let bit_index = index * 5 + shift;
                value <<= 1;
                if bit_index < 256 {
                    value |= usize::from((self.0[bit_index / 8] >> (7 - bit_index % 8)) & 1);
                }
            }
            write!(out, "{}", char::from(ALPHABET[value]))?;
        }
        Ok(())
    }
}

/// Kind of branch foreign-evidence requirement (`frankengit-evidence-bound-to-commit-8d3np`).
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub enum ForeignEvidenceRuleKind {
    /// Evidence must name the exact candidate commit being published to THIS
    /// repository incarnation and object format. When `allow_same_tree` is true,
    /// a record naming the same verified commit tree OID in this incarnation
    /// and object format also matches (for squash and rebase merges).
    Candidate { allow_same_tree: bool },
    /// Evidence names one specific commit in one named upstream dependency
    /// repository incarnation and object format. Dependency evidence NEVER
    /// satisfies a `Candidate` rule.
    Dependency {
        repository_incarnation: RepositoryIncarnationId,
        object_format: GitHashAlgorithm,
        commit_id: GitOid,
    },
}

impl ForeignEvidenceRuleKind {
    pub fn validate(&self) -> Result<(), CodecRefusal> {
        match *self {
            Self::Candidate { .. } => Ok(()),
            Self::Dependency {
                repository_incarnation,
                object_format,
                commit_id,
            } => {
                if *repository_incarnation.as_bytes() == [0_u8; 16] {
                    return Err(invalid_native("evidence_exchange.dependency_incarnation"));
                }
                if commit_id.is_zero() || commit_id.algorithm() != object_format {
                    return Err(invalid_native("evidence_exchange.dependency_commit"));
                }
                Ok(())
            }
        }
    }

    fn write(&self, out: &mut Encoder) -> Result<(), CodecRefusal> {
        self.validate()?;
        match *self {
            Self::Candidate { allow_same_tree } => {
                out.write_raw_byte(0);
                out.write_bool(allow_same_tree);
                Ok(())
            }
            Self::Dependency {
                repository_incarnation,
                object_format,
                commit_id,
            } => {
                out.write_raw_byte(1);
                out.write_opaque_id(repository_incarnation.as_bytes());
                out.write_git_hash_algorithm(object_format);
                out.write_git_oid(&commit_id);
                Ok(())
            }
        }
    }

    fn read(input: &mut Decoder<'_>) -> Result<Self, CodecRefusal> {
        let offset = input.offset();
        let kind = match input.read_raw_byte("evidence_exchange.rule_kind")? {
            0 => Self::Candidate {
                allow_same_tree: input.read_bool("evidence_exchange.allow_same_tree")?,
            },
            1 => {
                let repository_incarnation = RepositoryIncarnationId::from_bytes(
                    input.read_opaque_id("evidence_exchange.dependency_incarnation")?,
                );
                let object_format = input.read_git_hash_algorithm()?;
                let commit_id = input.read_git_oid()?;
                Self::Dependency {
                    repository_incarnation,
                    object_format,
                    commit_id,
                }
            }
            observed => {
                return Err(CodecRefusal::VariantUnknown {
                    field: "evidence_exchange.rule_kind",
                    observed: u32::from(observed),
                    offset,
                });
            }
        };
        kind.validate()?;
        Ok(kind)
    }
}

/// Administrator-configured maximum claim rank one trusted foreign origin may
/// assert (`frankengit-evidence-bound-to-commit-8d3np`).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SignerMaxRank {
    pub trust_domain: TrustDomain,
    pub origin_signer: OriginSigner,
    pub max_claim_rank: ClaimRank,
}

impl SignerMaxRank {
    #[must_use]
    pub fn key(&self) -> (&str, &str) {
        (self.trust_domain.as_str(), self.origin_signer.as_str())
    }

    fn write(&self, out: &mut Encoder) -> Result<(), CodecRefusal> {
        out.write_bytes(
            "evidence_exchange.signer_max_rank.trust_domain",
            self.trust_domain.as_str().as_bytes(),
        )?;
        out.write_bytes(
            "evidence_exchange.signer_max_rank.origin_signer",
            self.origin_signer.as_str().as_bytes(),
        )?;
        out.write_raw_byte(claim_rank_code(self.max_claim_rank));
        Ok(())
    }

    fn read(input: &mut Decoder<'_>) -> Result<Self, CodecRefusal> {
        let trust_domain = TrustDomain::parse(&read_utf8(
            input,
            "evidence_exchange.signer_max_rank.trust_domain",
            fgit_exchange::MAX_EXCHANGE_TEXT_BYTES,
        )?)
        .map_err(|_| invalid_native("evidence_exchange.signer_max_rank.trust_domain"))?;
        let origin_signer = OriginSigner::parse(&read_utf8(
            input,
            "evidence_exchange.signer_max_rank.origin_signer",
            fgit_exchange::MAX_EXCHANGE_TEXT_BYTES,
        )?)
        .map_err(|_| invalid_native("evidence_exchange.signer_max_rank.origin_signer"))?;
        let max_claim_rank = claim_rank_from_code(
            input.read_raw_byte("evidence_exchange.signer_max_rank.max_claim_rank")?,
            input.offset(),
        )?;
        Ok(Self {
            trust_domain,
            origin_signer,
            max_claim_rank,
        })
    }
}

/// One additional foreign-evidence requirement that tightens a protected branch.
///
/// Evaluated conjunctively alongside (never instead of) local required checks,
/// reviewers, path reviews, and merge-queue rules.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct BranchForeignEvidenceRequirement {
    pub branch: RefName,
    pub trust_domain: TrustDomain,
    pub origin_signer: OriginSigner,
    pub claim_id: String,
    pub claim_scope: String,
    pub min_claim_rank: ClaimRank,
    pub min_replay_completeness: ReplayCompleteness,
    /// Whether this rule matches the exact candidate commit or a named upstream dependency.
    pub kind: ForeignEvidenceRuleKind,
    /// Optional rule-level maximum age (in seconds from authority-stamped import time).
    pub max_age_secs: Option<u64>,
}

impl BranchForeignEvidenceRequirement {
    /// Deterministic ordering key for uniqueness and canonical sorting.
    #[must_use]
    pub fn selector_key(&self) -> (&[u8], &str, &str, &str, &str, ForeignEvidenceRuleKind) {
        (
            self.branch.as_bytes(),
            self.trust_domain.as_str(),
            self.origin_signer.as_str(),
            self.claim_id.as_str(),
            self.claim_scope.as_str(),
            self.kind,
        )
    }

    pub fn validate(&self) -> Result<(), CodecRefusal> {
        if !self.branch.as_bytes().starts_with(b"refs/heads/") {
            return Err(invalid_native("evidence_exchange.branch_namespace"));
        }
        EvidenceText::parse("claim_id", &self.claim_id)
            .map_err(|_| invalid_native("evidence_exchange.claim_id"))?;
        EvidenceText::parse("claim_scope", &self.claim_scope)
            .map_err(|_| invalid_native("evidence_exchange.claim_scope"))?;
        self.kind.validate()?;
        if self.max_age_secs == Some(0) {
            return Err(invalid_native("evidence_exchange.max_age_secs"));
        }
        Ok(())
    }

    /// Build the `fgit-exchange` requirement for this ADDITIONAL foreign tightening check.
    ///
    /// Because this is strictly an additional foreign requirement (not a local
    /// required check), `local_evidence_required` is `false`; local required
    /// checks ALWAYS keep `local_evidence_required = true` and are evaluated
    /// independently against local `WorkflowCheckObservedNative` events only.
    #[must_use]
    pub const fn to_foreign_tightening_requirement(&self) -> LocalEvidenceRequirement {
        LocalEvidenceRequirement::new(self.min_claim_rank, self.min_replay_completeness, false)
    }

    /// Build the counterpart requirement with `local_evidence_required = true`,
    /// demonstrating that `ImportedEvidence::local_use` always returns
    /// `ForeignEvidenceUse::SupplementalOnly` for any local required check.
    #[must_use]
    pub const fn as_local_required_check(&self) -> LocalEvidenceRequirement {
        LocalEvidenceRequirement::new(self.min_claim_rank, self.min_replay_completeness, true)
    }

    fn write_v1(&self, out: &mut Encoder) -> Result<(), CodecRefusal> {
        self.validate()?;
        out.write_ref_name(&self.branch)?;
        out.write_bytes(
            "evidence_exchange.trust_domain",
            self.trust_domain.as_str().as_bytes(),
        )?;
        out.write_bytes(
            "evidence_exchange.origin_signer",
            self.origin_signer.as_str().as_bytes(),
        )?;
        out.write_bytes("evidence_exchange.claim_id", self.claim_id.as_bytes())?;
        out.write_bytes("evidence_exchange.claim_scope", self.claim_scope.as_bytes())?;
        out.write_raw_byte(claim_rank_code(self.min_claim_rank));
        out.write_raw_byte(replay_completeness_code(self.min_replay_completeness));
        Ok(())
    }

    fn write_v2(&self, out: &mut Encoder) -> Result<(), CodecRefusal> {
        self.write_v1(out)?;
        self.kind.write(out)?;
        out.write_option(self.max_age_secs.as_ref(), |out, secs| {
            out.write_scalar(*secs);
            Ok(())
        })
    }

    fn read_v1(input: &mut Decoder<'_>) -> Result<Self, CodecRefusal> {
        let branch = input.read_ref_name()?;
        let trust_domain = TrustDomain::parse(&read_utf8(
            input,
            "evidence_exchange.trust_domain",
            fgit_exchange::MAX_EXCHANGE_TEXT_BYTES,
        )?)
        .map_err(|_| invalid_native("evidence_exchange.trust_domain"))?;
        let origin_signer = OriginSigner::parse(&read_utf8(
            input,
            "evidence_exchange.origin_signer",
            fgit_exchange::MAX_EXCHANGE_TEXT_BYTES,
        )?)
        .map_err(|_| invalid_native("evidence_exchange.origin_signer"))?;
        let claim_id = read_utf8(
            input,
            "evidence_exchange.claim_id",
            MAX_EVIDENCE_SELECTOR_BYTES,
        )?;
        let claim_scope = read_utf8(
            input,
            "evidence_exchange.claim_scope",
            MAX_EVIDENCE_SELECTOR_BYTES,
        )?;
        let min_claim_rank = claim_rank_from_code(
            input.read_raw_byte("evidence_exchange.min_claim_rank")?,
            input.offset(),
        )?;
        let min_replay_completeness = replay_completeness_from_code(
            input.read_raw_byte("evidence_exchange.min_replay_completeness")?,
            input.offset(),
        )?;
        let value = Self {
            branch,
            trust_domain,
            origin_signer,
            claim_id,
            claim_scope,
            min_claim_rank,
            min_replay_completeness,
            kind: ForeignEvidenceRuleKind::Candidate {
                allow_same_tree: false,
            },
            max_age_secs: None,
        };
        value.validate()?;
        Ok(value)
    }

    fn read_v2(input: &mut Decoder<'_>) -> Result<Self, CodecRefusal> {
        let mut value = Self::read_v1(input)?;
        value.kind = ForeignEvidenceRuleKind::read(input)?;
        value.max_age_secs = input.read_option("evidence_exchange.max_age_secs", |input| {
            input.read_scalar::<u64>("evidence_exchange.max_age_secs")
        })?;
        value.validate()?;
        Ok(value)
    }
}

/// Complete canonical repository policy for importing foreign evidence packs and
/// tightening protected branches with additional foreign evidence requirements.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct EvidenceExchangePolicy {
    /// Locally trusted foreign origins with ordered key histories, strictly sorted
    /// by `(trust_domain, signer)`.
    pub trusted_origins: Vec<OriginDescriptor>,
    /// Permitted foreign replay grades (strictly sorted by wire code, unique).
    pub permitted_replay_grades: Vec<ReplayCompleteness>,
    /// Additional foreign-evidence requirements on protected branches, strictly
    /// sorted and unique by [`BranchForeignEvidenceRequirement::selector_key`].
    pub branch_requirements: Vec<BranchForeignEvidenceRequirement>,
    /// Per-signer maximum claim ranks configured by the repository administrator,
    /// strictly sorted and unique by `(trust_domain, origin_signer)`. Any origin
    /// without an entry defaults fail-closed to [`ClaimRank::Benchmark`].
    pub signer_max_ranks: Vec<SignerMaxRank>,
    /// Policy-level maximum age (in seconds from authority-stamped import time)
    /// applied to all foreign-evidence rules. If a rule also specifies
    /// `max_age_secs`, the stricter bound applies.
    pub max_age_secs: Option<u64>,
}

impl EvidenceExchangePolicy {
    /// Convert the canonical policy into an executable [`fgit_exchange::ImportPolicy`].
    pub fn to_import_policy(&self) -> Result<ImportPolicy, ExchangeRefusal> {
        let replay = ReplayGradePolicy::accepting(&self.permitted_replay_grades);
        ImportPolicy::new(self.trusted_origins.clone(), replay)
    }

    /// Return all foreign-evidence tightening requirements configured for `branch`.
    #[must_use]
    pub fn requirements_for_branch(
        &self,
        branch: &RefName,
    ) -> Vec<&BranchForeignEvidenceRequirement> {
        self.branch_requirements
            .iter()
            .filter(|req| &req.branch == branch)
            .collect()
    }

    /// Return the administrator-configured maximum claim rank for one origin.
    /// Fails closed to [`ClaimRank::Benchmark`] when no explicit limit was set.
    #[must_use]
    pub fn max_rank_for(
        &self,
        trust_domain: &TrustDomain,
        origin_signer: &OriginSigner,
    ) -> ClaimRank {
        self.signer_max_ranks
            .iter()
            .find(|entry| {
                &entry.trust_domain == trust_domain && &entry.origin_signer == origin_signer
            })
            .map_or(ClaimRank::Benchmark, |entry| entry.max_claim_rank)
    }

    /// Effective maximum age for `req`, taking the stricter of policy-level and
    /// rule-level bounds.
    #[must_use]
    pub fn effective_max_age_secs(&self, req: &BranchForeignEvidenceRequirement) -> Option<u64> {
        match (self.max_age_secs, req.max_age_secs) {
            (Some(a), Some(b)) => Some(a.min(b)),
            (Some(a), None) => Some(a),
            (None, Some(b)) => Some(b),
            (None, None) => None,
        }
    }

    #[must_use]
    pub fn requires_v2_encoding(&self) -> bool {
        !self.signer_max_ranks.is_empty()
            || self.max_age_secs.is_some()
            || self.branch_requirements.iter().any(|req| {
                req.max_age_secs.is_some()
                    || req.kind
                        != ForeignEvidenceRuleKind::Candidate {
                            allow_same_tree: false,
                        }
            })
    }

    pub fn validate(&self) -> Result<(), CodecRefusal> {
        if self.trusted_origins.len() > MAX_TRUSTED_ORIGINS {
            return Err(invalid_native("evidence_exchange.trusted_origins"));
        }
        if self.trusted_origins.windows(2).any(|pair| {
            (pair[0].trust_domain().as_str(), pair[0].signer().as_str())
                >= (pair[1].trust_domain().as_str(), pair[1].signer().as_str())
        }) {
            return Err(invalid_native("evidence_exchange.trusted_origins_order"));
        }
        for origin in &self.trusted_origins {
            // Re-validate through fgit-exchange constructor invariants.
            OriginDescriptor::new(
                origin.trust_domain().clone(),
                origin.signer().clone(),
                origin.key_history().to_vec(),
            )
            .map_err(|_| invalid_native("evidence_exchange.origin"))?;
        }
        if self.permitted_replay_grades.len() > 4
            || self
                .permitted_replay_grades
                .windows(2)
                .any(|pair| replay_completeness_code(pair[0]) >= replay_completeness_code(pair[1]))
        {
            return Err(invalid_native("evidence_exchange.permitted_replay_grades"));
        }
        if self.branch_requirements.len() > MAX_BRANCH_FOREIGN_REQUIREMENTS
            || self
                .branch_requirements
                .windows(2)
                .any(|pair| pair[0].selector_key() >= pair[1].selector_key())
        {
            return Err(invalid_native("evidence_exchange.branch_requirements"));
        }
        if self.signer_max_ranks.len() > MAX_TRUSTED_ORIGINS
            || self
                .signer_max_ranks
                .windows(2)
                .any(|pair| pair[0].key() >= pair[1].key())
        {
            return Err(invalid_native("evidence_exchange.signer_max_ranks"));
        }
        for cap in &self.signer_max_ranks {
            let origin_configured = self.trusted_origins.iter().any(|origin| {
                origin.trust_domain() == &cap.trust_domain && origin.signer() == &cap.origin_signer
            });
            if !origin_configured {
                return Err(invalid_native(
                    "evidence_exchange.signer_max_rank_origin_unknown",
                ));
            }
        }
        if self.max_age_secs == Some(0) {
            return Err(invalid_native("evidence_exchange.max_age_secs"));
        }
        for req in &self.branch_requirements {
            req.validate()?;
            let origin_configured = self.trusted_origins.iter().any(|origin| {
                origin.trust_domain() == &req.trust_domain && origin.signer() == &req.origin_signer
            });
            if !origin_configured {
                return Err(invalid_native(
                    "evidence_exchange.requirement_origin_unknown",
                ));
            }
            if !self
                .permitted_replay_grades
                .contains(&req.min_replay_completeness)
                && !self.permitted_replay_grades.iter().any(|grade| {
                    replay_strength(*grade) >= replay_strength(req.min_replay_completeness)
                })
            {
                return Err(invalid_native(
                    "evidence_exchange.requirement_replay_unsatisfiable",
                ));
            }
        }
        self.to_import_policy()
            .map_err(|_| invalid_native("evidence_exchange.import_policy"))?;
        Ok(())
    }

    fn write(&self, out: &mut Encoder) -> Result<(), CodecRefusal> {
        self.validate()?;
        out.write_scalar(self.trusted_origins.len() as u32);
        for origin in &self.trusted_origins {
            write_origin(out, origin)?;
        }
        out.write_scalar(self.permitted_replay_grades.len() as u32);
        for grade in &self.permitted_replay_grades {
            out.write_raw_byte(replay_completeness_code(*grade));
        }
        out.write_scalar(self.branch_requirements.len() as u32);
        for req in &self.branch_requirements {
            req.write_v1(out)?;
        }
        Ok(())
    }

    fn write_v2(&self, out: &mut Encoder) -> Result<(), CodecRefusal> {
        self.validate()?;
        out.write_scalar(self.trusted_origins.len() as u32);
        for origin in &self.trusted_origins {
            write_origin(out, origin)?;
        }
        out.write_scalar(self.permitted_replay_grades.len() as u32);
        for grade in &self.permitted_replay_grades {
            out.write_raw_byte(replay_completeness_code(*grade));
        }
        out.write_scalar(self.branch_requirements.len() as u32);
        for req in &self.branch_requirements {
            req.write_v2(out)?;
        }
        out.write_scalar(self.signer_max_ranks.len() as u32);
        for cap in &self.signer_max_ranks {
            cap.write(out)?;
        }
        out.write_option(self.max_age_secs.as_ref(), |out, secs| {
            out.write_scalar(*secs);
            Ok(())
        })
    }

    fn read(input: &mut Decoder<'_>) -> Result<Self, CodecRefusal> {
        let origin_count = input.read_scalar::<u32>("evidence_exchange.trusted_origins")? as usize;
        if origin_count > MAX_TRUSTED_ORIGINS {
            return Err(invalid_native("evidence_exchange.trusted_origins"));
        }
        let mut trusted_origins = Vec::with_capacity(origin_count);
        for _ in 0..origin_count {
            trusted_origins.push(read_origin(input)?);
        }
        let grade_count =
            input.read_scalar::<u32>("evidence_exchange.permitted_replay_grades")? as usize;
        if grade_count > 4 {
            return Err(invalid_native("evidence_exchange.permitted_replay_grades"));
        }
        let mut permitted_replay_grades = Vec::with_capacity(grade_count);
        for _ in 0..grade_count {
            permitted_replay_grades.push(replay_completeness_from_code(
                input.read_raw_byte("evidence_exchange.replay_grade")?,
                input.offset(),
            )?);
        }
        let req_count = input.read_scalar::<u32>("evidence_exchange.branch_requirements")? as usize;
        if req_count > MAX_BRANCH_FOREIGN_REQUIREMENTS {
            return Err(invalid_native("evidence_exchange.branch_requirements"));
        }
        let mut branch_requirements = Vec::with_capacity(req_count);
        for _ in 0..req_count {
            branch_requirements.push(BranchForeignEvidenceRequirement::read_v1(input)?);
        }
        let policy = Self {
            trusted_origins,
            permitted_replay_grades,
            branch_requirements,
            signer_max_ranks: Vec::new(),
            max_age_secs: None,
        };
        policy.validate()?;
        Ok(policy)
    }

    fn read_v2(input: &mut Decoder<'_>) -> Result<Self, CodecRefusal> {
        let origin_count = input.read_scalar::<u32>("evidence_exchange.trusted_origins")? as usize;
        if origin_count > MAX_TRUSTED_ORIGINS {
            return Err(invalid_native("evidence_exchange.trusted_origins"));
        }
        let mut trusted_origins = Vec::with_capacity(origin_count);
        for _ in 0..origin_count {
            trusted_origins.push(read_origin(input)?);
        }
        let grade_count =
            input.read_scalar::<u32>("evidence_exchange.permitted_replay_grades")? as usize;
        if grade_count > 4 {
            return Err(invalid_native("evidence_exchange.permitted_replay_grades"));
        }
        let mut permitted_replay_grades = Vec::with_capacity(grade_count);
        for _ in 0..grade_count {
            permitted_replay_grades.push(replay_completeness_from_code(
                input.read_raw_byte("evidence_exchange.replay_grade")?,
                input.offset(),
            )?);
        }
        let req_count = input.read_scalar::<u32>("evidence_exchange.branch_requirements")? as usize;
        if req_count > MAX_BRANCH_FOREIGN_REQUIREMENTS {
            return Err(invalid_native("evidence_exchange.branch_requirements"));
        }
        let mut branch_requirements = Vec::with_capacity(req_count);
        for _ in 0..req_count {
            branch_requirements.push(BranchForeignEvidenceRequirement::read_v2(input)?);
        }
        let cap_count = input.read_scalar::<u32>("evidence_exchange.signer_max_ranks")? as usize;
        if cap_count > MAX_TRUSTED_ORIGINS {
            return Err(invalid_native("evidence_exchange.signer_max_ranks"));
        }
        let mut signer_max_ranks = Vec::with_capacity(cap_count);
        for _ in 0..cap_count {
            signer_max_ranks.push(SignerMaxRank::read(input)?);
        }
        let max_age_secs = input.read_option("evidence_exchange.max_age_secs", |input| {
            input.read_scalar::<u64>("evidence_exchange.max_age_secs")
        })?;
        let policy = Self {
            trusted_origins,
            permitted_replay_grades,
            branch_requirements,
            signer_max_ranks,
            max_age_secs,
        };
        policy.validate()?;
        Ok(policy)
    }
}

/// Command to install or replace the repository's canonical foreign-evidence policy.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct EvidenceExchangePolicyCommand {
    pub expected_version: ExpectedVersion,
    pub policy: EvidenceExchangePolicy,
}

impl EvidenceExchangePolicyCommand {
    pub fn proposed_event(&self, actor: PrincipalId) -> Result<ForgeEvent, RefusalCode> {
        self.policy
            .validate()
            .map_err(|_| RefusalCode::EvidenceInvalid)?;
        let version = match self.expected_version {
            ExpectedVersion::NewStream => AggregateVersion::FIRST,
            ExpectedVersion::Exactly(current) => current
                .next()
                .map_err(|_| RefusalCode::ResourceBudgetExceeded)?,
        };
        Ok(ForgeEvent {
            aggregate: AggregateId::EvidenceExchangePolicy,
            version,
            payload: ForgeEventPayload::EvidenceExchangePolicyChangedNative(
                NativeEvidenceExchangePolicyEvent {
                    actor,
                    policy: self.policy.clone(),
                },
            ),
        })
    }
}

/// Canonical event replacing the repository's `EvidenceExchangePolicy`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct NativeEvidenceExchangePolicyEvent {
    pub actor: PrincipalId,
    pub policy: EvidenceExchangePolicy,
}

impl NativeEvidenceExchangePolicyEvent {
    #[must_use]
    pub(super) fn is_v2(&self) -> bool {
        self.policy.requires_v2_encoding()
    }

    pub(super) fn write(&self, out: &mut Encoder) -> Result<(), CodecRefusal> {
        out.write_opaque_id(self.actor.as_bytes());
        self.policy.write(out)
    }

    pub(super) fn write_v2(&self, out: &mut Encoder) -> Result<(), CodecRefusal> {
        out.write_opaque_id(self.actor.as_bytes());
        self.policy.write_v2(out)
    }

    pub(super) fn read(input: &mut Decoder<'_>) -> Result<Self, CodecRefusal> {
        let actor = PrincipalId::from_bytes(input.read_opaque_id("evidence_exchange.actor")?);
        let policy = EvidenceExchangePolicy::read(input)?;
        Ok(Self { actor, policy })
    }

    pub(super) fn read_v2(input: &mut Decoder<'_>) -> Result<Self, CodecRefusal> {
        let actor = PrincipalId::from_bytes(input.read_opaque_id("evidence_exchange.actor")?);
        let policy = EvidenceExchangePolicy::read_v2(input)?;
        Ok(Self { actor, policy })
    }
}

/// Current materialized canonical foreign-evidence policy snapshot.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct EvidenceExchangePolicySnapshot {
    pub version: AggregateVersion,
    pub updated_by: PrincipalId,
    pub policy: EvidenceExchangePolicy,
}

/// Apply one canonical `EvidenceExchangePolicyChangedNative` event.
pub fn apply_policy_event(
    previous: Option<&EvidenceExchangePolicySnapshot>,
    event: &ForgeEvent,
) -> Result<EvidenceExchangePolicySnapshot, RefusalCode> {
    let (
        AggregateId::EvidenceExchangePolicy,
        ForgeEventPayload::EvidenceExchangePolicyChangedNative(ev),
    ) = (event.aggregate, &event.payload)
    else {
        return Err(RefusalCode::EvidenceInvalid);
    };
    ev.policy
        .validate()
        .map_err(|_| RefusalCode::EvidenceInvalid)?;
    match previous {
        None => {
            if event.version != AggregateVersion::FIRST {
                return Err(RefusalCode::EvidenceStale);
            }
        }
        Some(prev) => {
            let expected = prev
                .version
                .next()
                .map_err(|_| RefusalCode::ResourceBudgetExceeded)?;
            if event.version != expected {
                return Err(RefusalCode::EvidenceStale);
            }
        }
    }
    Ok(EvidenceExchangePolicySnapshot {
        version: event.version,
        updated_by: ev.actor,
        policy: ev.policy.clone(),
    })
}

/// Canonical event persisting one independently verified foreign evidence record
/// and its signed `fgit_exchange::EvidenceExchangeBundle` envelope.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct NativeForeignEvidenceEvent {
    pub actor: PrincipalId,
    pub evidence_id: EvidenceRecordId,
    pub trust_domain: TrustDomain,
    pub origin_signer: OriginSigner,
    pub claim_id: String,
    pub claim_scope: String,
    pub claim_rank: ClaimRank,
    pub evidence_rank: ClaimRank,
    pub recomputed_replay_completeness: ReplayCompleteness,
    pub supersedes: Option<EvidenceRecordId>,
    pub bundle_frame: Vec<u8>,
    pub signature: DetachedSignature,
    pub verified_artifact_count: u32,
    pub verified_bytes: u64,
    /// Typed commit subject copied from the verified v1.1 `EvidenceRecord`.
    /// `None` for legacy v1.0 records (which never satisfy a rule).
    pub subject: Option<EvidenceSubject>,
    /// Authority-clock UNIX timestamp (seconds) stamped at import time.
    /// `0` for legacy v1.0 events imported before authority-clock stamping.
    pub imported_at_unix: u64,
}

impl NativeForeignEvidenceEvent {
    #[must_use]
    pub const fn is_v2(&self) -> bool {
        self.subject.is_some() || self.imported_at_unix != 0
    }

    #[must_use]
    pub fn aggregate_id(&self) -> ForeignEvidenceId {
        ForeignEvidenceId::from_record_id(self.evidence_id)
    }

    #[must_use]
    pub fn bundle(&self) -> EvidenceExchangeBundle {
        EvidenceExchangeBundle::from_wire(self.bundle_frame.clone(), self.signature)
    }

    pub fn validate(&self) -> Result<(), CodecRefusal> {
        EvidenceText::parse("claim_id", &self.claim_id)
            .map_err(|_| invalid_native("foreign_evidence.claim_id"))?;
        EvidenceText::parse("claim_scope", &self.claim_scope)
            .map_err(|_| invalid_native("foreign_evidence.claim_scope"))?;
        if !self.evidence_rank.justifies(self.claim_rank) {
            return Err(invalid_native("foreign_evidence.claim_rank"));
        }
        if self.bundle_frame.is_empty() || self.bundle_frame.len() > MAX_FOREIGN_BUNDLE_FRAME_BYTES
        {
            return Err(invalid_native("foreign_evidence.bundle_frame"));
        }
        if let Some(subject) = &self.subject {
            subject
                .validate()
                .map_err(|_| invalid_native("foreign_evidence.subject"))?;
        }
        Ok(())
    }

    pub fn proposed_event(&self) -> Result<ForgeEvent, RefusalCode> {
        self.validate().map_err(|_| RefusalCode::EvidenceInvalid)?;
        Ok(ForgeEvent {
            aggregate: AggregateId::ForeignEvidence(self.aggregate_id()),
            version: AggregateVersion::FIRST,
            payload: ForgeEventPayload::ForeignEvidenceImportedNative(self.clone()),
        })
    }

    pub(super) fn write(&self, out: &mut Encoder) -> Result<(), CodecRefusal> {
        self.validate()?;
        out.write_opaque_id(self.actor.as_bytes());
        out.write_internal_object_id(self.evidence_id.as_internal_object_id())?;
        out.write_bytes(
            "foreign_evidence.trust_domain",
            self.trust_domain.as_str().as_bytes(),
        )?;
        out.write_bytes(
            "foreign_evidence.origin_signer",
            self.origin_signer.as_str().as_bytes(),
        )?;
        out.write_bytes("foreign_evidence.claim_id", self.claim_id.as_bytes())?;
        out.write_bytes("foreign_evidence.claim_scope", self.claim_scope.as_bytes())?;
        out.write_raw_byte(claim_rank_code(self.claim_rank));
        out.write_raw_byte(claim_rank_code(self.evidence_rank));
        out.write_raw_byte(replay_completeness_code(
            self.recomputed_replay_completeness,
        ));
        out.write_option(self.supersedes.as_ref(), |out, id| {
            out.write_internal_object_id(id.as_internal_object_id())
        })?;
        out.write_bytes("foreign_evidence.bundle_frame", &self.bundle_frame)?;
        write_detached_signature(out, &self.signature)?;
        out.write_scalar(self.verified_artifact_count);
        out.write_scalar(self.verified_bytes);
        Ok(())
    }

    pub(super) fn write_v2(&self, out: &mut Encoder) -> Result<(), CodecRefusal> {
        self.write(out)?;
        out.write_option(self.subject.as_ref(), |out, subject| {
            out.write_opaque_id(subject.repository_incarnation().as_bytes());
            out.write_git_hash_algorithm(subject.object_format());
            out.write_git_oid(&subject.commit_id());
            out.write_option(subject.tree_id().as_ref(), |out, tree| {
                out.write_git_oid(tree);
                Ok(())
            })
        })?;
        out.write_scalar(self.imported_at_unix);
        Ok(())
    }

    pub(super) fn read(input: &mut Decoder<'_>) -> Result<Self, CodecRefusal> {
        let actor = PrincipalId::from_bytes(input.read_opaque_id("foreign_evidence.actor")?);
        let evidence_id =
            EvidenceRecordId::from_internal_object_id(input.read_internal_object_id()?)?;
        let trust_domain = TrustDomain::parse(&read_utf8(
            input,
            "foreign_evidence.trust_domain",
            fgit_exchange::MAX_EXCHANGE_TEXT_BYTES,
        )?)
        .map_err(|_| invalid_native("foreign_evidence.trust_domain"))?;
        let origin_signer = OriginSigner::parse(&read_utf8(
            input,
            "foreign_evidence.origin_signer",
            fgit_exchange::MAX_EXCHANGE_TEXT_BYTES,
        )?)
        .map_err(|_| invalid_native("foreign_evidence.origin_signer"))?;
        let claim_id = read_utf8(
            input,
            "foreign_evidence.claim_id",
            MAX_EVIDENCE_SELECTOR_BYTES,
        )?;
        let claim_scope = read_utf8(
            input,
            "foreign_evidence.claim_scope",
            MAX_EVIDENCE_SELECTOR_BYTES,
        )?;
        let claim_rank = claim_rank_from_code(
            input.read_raw_byte("foreign_evidence.claim_rank")?,
            input.offset(),
        )?;
        let evidence_rank = claim_rank_from_code(
            input.read_raw_byte("foreign_evidence.evidence_rank")?,
            input.offset(),
        )?;
        let recomputed_replay_completeness = replay_completeness_from_code(
            input.read_raw_byte("foreign_evidence.recomputed_replay_completeness")?,
            input.offset(),
        )?;
        let supersedes = input.read_option("foreign_evidence.supersedes", |input| {
            EvidenceRecordId::from_internal_object_id(input.read_internal_object_id()?)
                .map_err(CodecRefusal::from)
        })?;
        let bundle_frame = input.read_bytes("foreign_evidence.bundle_frame")?.to_vec();
        if bundle_frame.is_empty() || bundle_frame.len() > MAX_FOREIGN_BUNDLE_FRAME_BYTES {
            return Err(invalid_native("foreign_evidence.bundle_frame"));
        }
        let signature = read_detached_signature(input)?;
        let verified_artifact_count =
            input.read_scalar::<u32>("foreign_evidence.verified_artifact_count")?;
        let verified_bytes = input.read_scalar::<u64>("foreign_evidence.verified_bytes")?;
        let event = Self {
            actor,
            evidence_id,
            trust_domain,
            origin_signer,
            claim_id,
            claim_scope,
            claim_rank,
            evidence_rank,
            recomputed_replay_completeness,
            supersedes,
            bundle_frame,
            signature,
            verified_artifact_count,
            verified_bytes,
            subject: None,
            imported_at_unix: 0,
        };
        event.validate()?;
        Ok(event)
    }

    pub(super) fn read_v2(input: &mut Decoder<'_>) -> Result<Self, CodecRefusal> {
        let mut event = Self::read(input)?;
        event.subject = input.read_option("foreign_evidence.subject", |input| {
            let incarnation = RepositoryIncarnationId::from_bytes(
                input.read_opaque_id("foreign_evidence.subject.incarnation")?,
            );
            let object_format = input.read_git_hash_algorithm()?;
            let commit_id = input.read_git_oid()?;
            let tree_id = input.read_option("foreign_evidence.subject.tree_id", |input| {
                input.read_git_oid()
            })?;
            EvidenceSubject::new(incarnation, object_format, commit_id, tree_id)
                .map_err(|_| invalid_native("foreign_evidence.subject"))
        })?;
        event.imported_at_unix = input.read_scalar::<u64>("foreign_evidence.imported_at_unix")?;
        event.validate()?;
        Ok(event)
    }
}

pub(super) fn validate_event_shape(event: &ForgeEvent) -> Result<(), CodecRefusal> {
    if matches!(event.aggregate, AggregateId::EvidenceExchangePolicy)
        != matches!(
            event.payload,
            ForgeEventPayload::EvidenceExchangePolicyChangedNative(_)
        )
    {
        return Err(invalid_native("evidence_exchange.policy_aggregate"));
    }
    if matches!(event.aggregate, AggregateId::ForeignEvidence(_))
        != matches!(
            event.payload,
            ForgeEventPayload::ForeignEvidenceImportedNative(_)
        )
    {
        return Err(invalid_native("foreign_evidence.aggregate"));
    }
    if let ForgeEventPayload::EvidenceExchangePolicyChangedNative(ev) = &event.payload {
        ev.policy.validate()?;
    }
    if let (
        AggregateId::ForeignEvidence(aggregate_id),
        ForgeEventPayload::ForeignEvidenceImportedNative(ev),
    ) = (event.aggregate, &event.payload)
    {
        ev.validate()?;
        if event.version != AggregateVersion::FIRST || ev.aggregate_id() != aggregate_id {
            return Err(invalid_native("foreign_evidence.identity"));
        }
    }
    Ok(())
}

/// Write a `DetachedSignature` losslessly into a canonical encoder.
pub fn write_detached_signature(
    out: &mut Encoder,
    sig: &DetachedSignature,
) -> Result<(), CodecRefusal> {
    out.write_scalar(sig.scheme());
    out.write_scalar(sig.purpose().code_point());
    out.write_scalar(sig.epoch().get());
    out.write_raw(sig.key_commitment());
    out.write_raw(sig.declared_verifying_key().as_bytes());
    out.write_raw(sig.signature());
    Ok(())
}

/// Read a `DetachedSignature` losslessly from a canonical decoder.
pub fn read_detached_signature(input: &mut Decoder<'_>) -> Result<DetachedSignature, CodecRefusal> {
    let scheme = input.read_scalar::<u16>("detached_signature.scheme")?;
    let purpose_code = input.read_scalar::<u16>("detached_signature.purpose")?;
    let purpose = KeyPurpose::from_code_point(purpose_code)
        .ok_or_else(|| invalid_native("detached_signature.purpose"))?;
    let epoch = KeyEpoch::new(input.read_scalar::<u32>("detached_signature.epoch")?)
        .ok_or_else(|| invalid_native("detached_signature.epoch"))?;
    let mut commitment = [0_u8; TAG_BYTES];
    commitment.copy_from_slice(input.take("detached_signature.key_commitment", TAG_BYTES)?);
    let mut verifying_key = [0_u8; PUBLIC_KEY_BYTES];
    verifying_key
        .copy_from_slice(input.take("detached_signature.verifying_key", PUBLIC_KEY_BYTES)?);
    let mut signature = [0_u8; SIGNATURE_BYTES];
    signature.copy_from_slice(input.take("detached_signature.signature", SIGNATURE_BYTES)?);
    Ok(DetachedSignature::from_parts(
        scheme,
        purpose,
        epoch,
        commitment,
        verifying_key,
        signature,
    ))
}

fn write_origin(out: &mut Encoder, origin: &OriginDescriptor) -> Result<(), CodecRefusal> {
    out.write_bytes(
        "evidence_exchange.origin_trust_domain",
        origin.trust_domain().as_str().as_bytes(),
    )?;
    out.write_bytes(
        "evidence_exchange.origin_signer",
        origin.signer().as_str().as_bytes(),
    )?;
    out.write_scalar(origin.key_history().len() as u32);
    for key in origin.key_history() {
        out.write_scalar(key.epoch().get());
        out.write_raw_byte(key_lifecycle_code(key.lifecycle()));
        out.write_raw(&key.commitment());
        out.write_raw(key.verifying_key().as_bytes());
    }
    Ok(())
}

fn read_origin(input: &mut Decoder<'_>) -> Result<OriginDescriptor, CodecRefusal> {
    let trust_domain = TrustDomain::parse(&read_utf8(
        input,
        "evidence_exchange.origin_trust_domain",
        fgit_exchange::MAX_EXCHANGE_TEXT_BYTES,
    )?)
    .map_err(|_| invalid_native("evidence_exchange.origin_trust_domain"))?;
    let signer = OriginSigner::parse(&read_utf8(
        input,
        "evidence_exchange.origin_signer",
        fgit_exchange::MAX_EXCHANGE_TEXT_BYTES,
    )?)
    .map_err(|_| invalid_native("evidence_exchange.origin_signer"))?;
    let key_count = input.read_scalar::<u32>("evidence_exchange.origin_key_history")? as usize;
    if key_count == 0 || key_count > fgit_exchange::MAX_ORIGIN_KEYS {
        return Err(invalid_native("evidence_exchange.origin_key_history"));
    }
    let mut keys = Vec::with_capacity(key_count);
    for _ in 0..key_count {
        let epoch = KeyEpoch::new(input.read_scalar::<u32>("evidence_exchange.key_epoch")?)
            .ok_or_else(|| invalid_native("evidence_exchange.key_epoch"))?;
        let lifecycle = key_lifecycle_from_code(
            input.read_raw_byte("evidence_exchange.key_lifecycle")?,
            input.offset(),
        )?;
        let mut commitment = [0_u8; TAG_BYTES];
        commitment.copy_from_slice(input.take("evidence_exchange.key_commitment", TAG_BYTES)?);
        let mut verifying_key = [0_u8; PUBLIC_KEY_BYTES];
        verifying_key
            .copy_from_slice(input.take("evidence_exchange.verifying_key", PUBLIC_KEY_BYTES)?);
        keys.push(OriginSigningKey::new(
            epoch,
            lifecycle,
            commitment,
            VerifyingKey::from_bytes(verifying_key),
        ));
    }
    OriginDescriptor::new(trust_domain, signer, keys)
        .map_err(|_| invalid_native("evidence_exchange.origin"))
}

fn read_utf8(
    input: &mut Decoder<'_>,
    field: &'static str,
    max_len: usize,
) -> Result<String, CodecRefusal> {
    let bytes = input.read_bytes(field)?;
    if bytes.len() > max_len {
        return Err(invalid_native(field));
    }
    std::str::from_utf8(bytes)
        .map(str::to_owned)
        .map_err(|_| invalid_native(field))
}

#[must_use]
pub const fn claim_rank_code(rank: ClaimRank) -> u8 {
    match rank {
        ClaimRank::Benchmark => 0,
        ClaimRank::Slo => 1,
        ClaimRank::Statistical => 2,
        ClaimRank::BoundedModel => 3,
        ClaimRank::Proof => 4,
        ClaimRank::Invariant => 5,
    }
}

pub fn claim_rank_from_code(code: u8, offset: u64) -> Result<ClaimRank, CodecRefusal> {
    match code {
        0 => Ok(ClaimRank::Benchmark),
        1 => Ok(ClaimRank::Slo),
        2 => Ok(ClaimRank::Statistical),
        3 => Ok(ClaimRank::BoundedModel),
        4 => Ok(ClaimRank::Proof),
        5 => Ok(ClaimRank::Invariant),
        observed => Err(CodecRefusal::VariantUnknown {
            field: "evidence_exchange.claim_rank",
            observed: u32::from(observed),
            offset,
        }),
    }
}

#[must_use]
pub const fn replay_completeness_code(grade: ReplayCompleteness) -> u8 {
    match grade {
        ReplayCompleteness::Replayable => 0,
        ReplayCompleteness::Structural => 1,
        ReplayCompleteness::VerifiableIfSupplied => 2,
        ReplayCompleteness::AuditOnly => 3,
    }
}

pub fn replay_completeness_from_code(
    code: u8,
    offset: u64,
) -> Result<ReplayCompleteness, CodecRefusal> {
    match code {
        0 => Ok(ReplayCompleteness::Replayable),
        1 => Ok(ReplayCompleteness::Structural),
        2 => Ok(ReplayCompleteness::VerifiableIfSupplied),
        3 => Ok(ReplayCompleteness::AuditOnly),
        observed => Err(CodecRefusal::VariantUnknown {
            field: "evidence_exchange.replay_completeness",
            observed: u32::from(observed),
            offset,
        }),
    }
}

const fn replay_strength(grade: ReplayCompleteness) -> u8 {
    match grade {
        ReplayCompleteness::Replayable => 3,
        ReplayCompleteness::Structural => 2,
        ReplayCompleteness::VerifiableIfSupplied => 1,
        ReplayCompleteness::AuditOnly => 0,
    }
}

const fn key_lifecycle_code(lifecycle: KeyLifecycle) -> u8 {
    match lifecycle {
        KeyLifecycle::Active => 0,
        KeyLifecycle::Retired => 1,
        KeyLifecycle::Revoked => 2,
        KeyLifecycle::Erased => 3,
    }
}

fn key_lifecycle_from_code(code: u8, offset: u64) -> Result<KeyLifecycle, CodecRefusal> {
    match code {
        0 => Ok(KeyLifecycle::Active),
        1 => Ok(KeyLifecycle::Retired),
        2 => Ok(KeyLifecycle::Revoked),
        3 => Ok(KeyLifecycle::Erased),
        observed => Err(CodecRefusal::VariantUnknown {
            field: "evidence_exchange.key_lifecycle",
            observed: u32::from(observed),
            offset,
        }),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::event::ForgeEventBatch;
    use fgit_codec::{DecodeLimits, decode_body, encode_body};
    use fgit_crypto::{
        Digest, DigestAlgorithm, DigestBytes, Identity, KeyScope, RootSecret, SecretKey,
    };
    use fgit_evidence::{EvidenceArtifact, EvidenceContext, EvidenceRecord, EvidenceRecordBody};
    use fgit_exchange::{ArtifactAvailability, ArtifactResolver, ForeignEvidenceUse};

    struct AllVerified;
    impl ArtifactResolver for AllVerified {
        fn resolve(&self, _: &fgit_evidence::EvidenceArtifact) -> ArtifactAvailability {
            ArtifactAvailability::Verified
        }
    }

    fn sample_origin() -> (SecretKey<Identity>, OriginDescriptor) {
        let root = RootSecret::from_bytes([0x42; 32]);
        let key = SecretKey::<Identity>::derive(
            &root,
            KeyEpoch::FIRST,
            KeyScope::tenant(b"upstream-dep-origin"),
        );
        let descriptor = OriginDescriptor::new(
            TrustDomain::parse("upstream.example").unwrap(),
            OriginSigner::parse("release-bot").unwrap(),
            vec![OriginSigningKey::new(
                key.id().epoch(),
                KeyLifecycle::Active,
                *key.id().commitment(),
                key.verifying_key(),
            )],
        )
        .unwrap();
        (key, descriptor)
    }

    fn sample_record(claim_rank: ClaimRank, evidence_rank: ClaimRank) -> EvidenceRecord {
        let artifact = EvidenceArtifact::new(
            EvidenceText::parse("artifact_location", "artifact:unit-proof.bin").unwrap(),
            Digest::new(
                DigestAlgorithm::Sha256.id(),
                DigestBytes::try_new(&sha256_digest(b"unit-proof-artifact-bytes")).unwrap(),
            ),
        );
        let context = EvidenceContext::new(
            vec![EvidenceText::parse("source_input", "commit:abc123").unwrap()],
            EvidenceText::parse("implementation", "fgit-node@0.0.1").unwrap(),
            EvidenceText::parse("toolchain", "nightly-2026-12-12").unwrap(),
            EvidenceText::parse("selection_strata", "unit-suite").unwrap(),
            EvidenceText::parse("exact_window", "head:1").unwrap(),
            EvidenceText::parse("policy_regime", "ci-strict").unwrap(),
            vec![EvidenceText::parse("assumption", "deterministic-seed").unwrap()],
            EvidenceText::parse("verifier_class", "trusted-workflow").unwrap(),
            vec![artifact],
            EvidenceText::parse("deterministic_fallback", "fail-closed").unwrap(),
            ReplayCompleteness::Replayable,
            None,
        )
        .unwrap();
        let body = EvidenceRecordBody::new(
            EvidenceText::parse("claim_id", "dep-core@1.2.3/tests").unwrap(),
            EvidenceText::parse("claim_scope", "release/v1.2.3").unwrap(),
            claim_rank,
            evidence_rank,
            context,
        )
        .unwrap();
        EvidenceRecord::new(body).unwrap()
    }

    #[test]
    fn evidence_exchange_policy_and_import_events_roundtrip_canonically() {
        let (key, origin) = sample_origin();
        let dep_inc = RepositoryIncarnationId::from_bytes([0x55; 16]);
        let dep_commit = GitOid::Sha1(fgit_types::GitOidSha1::from_bytes([0x66; 20]));
        let dep_tree = GitOid::Sha1(fgit_types::GitOidSha1::from_bytes([0x77; 20]));
        let req = BranchForeignEvidenceRequirement {
            branch: RefName::try_new(b"refs/heads/main").unwrap(),
            trust_domain: origin.trust_domain().clone(),
            origin_signer: origin.signer().clone(),
            claim_id: "dep-core@1.2.3/tests".into(),
            claim_scope: "release/v1.2.3".into(),
            min_claim_rank: ClaimRank::Proof,
            min_replay_completeness: ReplayCompleteness::Replayable,
            kind: ForeignEvidenceRuleKind::Dependency {
                repository_incarnation: dep_inc,
                object_format: GitHashAlgorithm::Sha1,
                commit_id: dep_commit,
            },
            max_age_secs: Some(3600),
        };
        let policy = EvidenceExchangePolicy {
            trusted_origins: vec![origin.clone()],
            permitted_replay_grades: vec![ReplayCompleteness::Replayable],
            branch_requirements: vec![req.clone()],
            signer_max_ranks: vec![SignerMaxRank {
                trust_domain: origin.trust_domain().clone(),
                origin_signer: origin.signer().clone(),
                max_claim_rank: ClaimRank::Proof,
            }],
            max_age_secs: Some(7200),
        };
        let policy_cmd = EvidenceExchangePolicyCommand {
            expected_version: ExpectedVersion::NewStream,
            policy: policy.clone(),
        };
        let actor = PrincipalId::from_bytes([0x11; 16]);
        let policy_event = policy_cmd.proposed_event(actor).unwrap();
        let batch = ForgeEventBatch::of_one(policy_event.clone());
        let encoded = encode_body(&batch).unwrap();
        let decoded: ForgeEventBatch = decode_body(&encoded, DecodeLimits::DEFAULT).unwrap();
        assert_eq!(decoded.events, vec![policy_event]);

        let subject =
            EvidenceSubject::new(dep_inc, GitHashAlgorithm::Sha1, dep_commit, Some(dep_tree))
                .unwrap();
        let record = EvidenceRecord::new(
            sample_record(ClaimRank::Proof, ClaimRank::Proof)
                .body()
                .clone()
                .with_subject(subject)
                .unwrap(),
        )
        .unwrap();
        let bundle =
            EvidenceExchangeBundle::export(origin.clone(), vec![record.clone()], &key).unwrap();
        let import_policy = policy.to_import_policy().unwrap();
        let imported = bundle
            .import(&import_policy, &AllVerified, DecodeLimits::DEFAULT)
            .unwrap();
        assert_eq!(imported.len(), 1);
        // Tightening foreign requirement succeeds, while local-required counterpart refuses to satisfy!
        assert_eq!(
            imported[0].local_use(&import_policy, req.to_foreign_tightening_requirement()),
            ForeignEvidenceUse::MaySatisfy
        );
        assert_eq!(
            imported[0].local_use(&import_policy, req.as_local_required_check()),
            ForeignEvidenceUse::SupplementalOnly
        );

        let import_ev = NativeForeignEvidenceEvent {
            actor,
            evidence_id: record.id(),
            trust_domain: origin.trust_domain().clone(),
            origin_signer: origin.signer().clone(),
            claim_id: record.body().claim_id().as_str().to_owned(),
            claim_scope: record.body().claim_scope().as_str().to_owned(),
            claim_rank: record.body().claim_rank(),
            evidence_rank: record.body().evidence_rank(),
            recomputed_replay_completeness: imported[0].replay_completeness(),
            supersedes: record.body().context().supersedes(),
            bundle_frame: bundle.frame().to_vec(),
            signature: *bundle.signature(),
            verified_artifact_count: 0,
            verified_bytes: bundle.frame().len() as u64,
            subject: Some(subject),
            imported_at_unix: 1_700_000_000,
        };
        let agg_id = import_ev.aggregate_id();
        let label = agg_id.to_string();
        assert_eq!(label.len(), 56);
        assert_eq!(ForeignEvidenceId::from_label(&label), Some(agg_id));

        let fev = import_ev.proposed_event().unwrap();
        let batch2 = ForgeEventBatch::of_one(fev.clone());
        let encoded2 = encode_body(&batch2).unwrap();
        let decoded2: ForgeEventBatch = decode_body(&encoded2, DecodeLimits::DEFAULT).unwrap();
        assert_eq!(decoded2.events, vec![fev]);
    }

    #[test]
    fn policy_refuses_unknown_origin_and_unsatisfiable_replay_grade() {
        let (_, origin) = sample_origin();
        let unknown_origin_policy = EvidenceExchangePolicy {
            trusted_origins: vec![origin.clone()],
            permitted_replay_grades: vec![ReplayCompleteness::Replayable],
            branch_requirements: vec![BranchForeignEvidenceRequirement {
                branch: RefName::try_new(b"refs/heads/main").unwrap(),
                trust_domain: TrustDomain::parse("other.example").unwrap(),
                origin_signer: origin.signer().clone(),
                claim_id: "dep-core@1.2.3/tests".into(),
                claim_scope: "release/v1.2.3".into(),
                min_claim_rank: ClaimRank::Proof,
                min_replay_completeness: ReplayCompleteness::Replayable,
                kind: ForeignEvidenceRuleKind::Candidate {
                    allow_same_tree: false,
                },
                max_age_secs: None,
            }],
            signer_max_ranks: Vec::new(),
            max_age_secs: None,
        };
        assert!(unknown_origin_policy.validate().is_err());

        let unsatisfiable_replay = EvidenceExchangePolicy {
            trusted_origins: vec![origin.clone()],
            permitted_replay_grades: vec![ReplayCompleteness::AuditOnly],
            branch_requirements: vec![BranchForeignEvidenceRequirement {
                branch: RefName::try_new(b"refs/heads/main").unwrap(),
                trust_domain: origin.trust_domain().clone(),
                origin_signer: origin.signer().clone(),
                claim_id: "dep-core@1.2.3/tests".into(),
                claim_scope: "release/v1.2.3".into(),
                min_claim_rank: ClaimRank::Proof,
                min_replay_completeness: ReplayCompleteness::Replayable,
                kind: ForeignEvidenceRuleKind::Candidate {
                    allow_same_tree: false,
                },
                max_age_secs: None,
            }],
            signer_max_ranks: Vec::new(),
            max_age_secs: None,
        };
        assert!(unsatisfiable_replay.validate().is_err());
    }
}
