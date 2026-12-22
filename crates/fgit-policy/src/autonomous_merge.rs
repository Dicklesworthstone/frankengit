//! Policy-gated autonomous merge rules and fail-closed evaluator (Plan §25.9,
//! `frankengit-ckw6`).
//!
//! # Constitutional Boundary (`AGENTS.md` §§8, 9; Plan §4.3)
//!
//! - **Disabled by default**: a protected branch never admits autonomous merges
//!   unless an explicit opt-in [`AutonomousMergePolicy`] is enabled for that
//!   branch pattern.
//! - **Model/graph scores may NEVER authorize a merge**: untrusted text (PR
//!   title/body, commit messages, agent rationale) and model confidence scores
//!   are structurally excluded from authorization predicates. Presenting an
//!   advisory score without deterministic evidence or attempting to authorize
//!   via untrusted prose fails closed.
//! - **Deterministic exact-input binding**: admission binds exact target tip,
//!   exact candidate commit, exact policy epoch, non-revoked sponsor + agent
//!   capability snapshot, exact-candidate CI checks, machine-classified
//!   7-dimension verifier independence, sensitive-path exclusion, diff &
//!   autonomy budgets, zero unresolved security findings, and rollback-ready
//!   RCR attribution.
//! - **Pure Rust, `#![forbid(unsafe_code)]`, integer-only, zero ambient I/O.**

use core::fmt;
use std::collections::{BTreeMap, BTreeSet};

use fgit_codec::{CodecRefusal, Decoder, Encoder};
use fgit_crypto::sha256_digest;
use fgit_types::{AsciiSlug, GitOid, PolicyEpoch, PrincipalId, RefName};

use crate::basis::StatusCheckConclusion;
use crate::error::RefPatternRefusal;
use crate::glob::RefPattern;

/// Current binary codec version for [`AutonomousMergePolicy`].
pub const AUTONOMOUS_MERGE_POLICY_SCHEMA_VERSION: u16 = 1;

/// Hard pre-allocation byte ceiling for encoded [`AutonomousMergePolicy`] frames.
pub const MAX_AUTONOMOUS_POLICY_FRAME_BYTES: usize = 64 * 1024;

/// Maximum allowlist or sensitive path patterns per branch policy.
pub const MAX_AUTONOMOUS_PATH_PATTERNS: usize = 64;

/// Maximum sensitive exact basenames per branch policy.
pub const MAX_AUTONOMOUS_SENSITIVE_BASENAMES: usize = 64;

/// Maximum required exact-candidate CI checks per branch policy.
pub const MAX_AUTONOMOUS_REQUIRED_CHECKS: usize = 64;

/// Maximum changed paths evaluated per autonomous merge candidate.
pub const MAX_AUTONOMOUS_CHANGED_PATHS: usize = 4_096;

/// Maximum byte length of a single path or basename entry.
pub const MAX_AUTONOMOUS_PATH_BYTES: usize = 4_096;

const POLICY_MAGIC: &[u8] = b"FGIT-AUTONOMOUS-MERGE-POLICY-V1\0";
const RECEIPT_DOMAIN: &[u8] = b"frankengit/autonomous-merge-decision-receipt/v1\0";

/// The seven verifier independence dimensions (`NORMATIVE_PROTOCOL_CONTRACTS.md`
/// §28; mirrors `fgit-agent::ecc::IndependenceDimension` without crossing
/// crate-layer boundaries).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum AutonomousVerifierDimension {
    Workspace,
    Credentials,
    Harness,
    Context,
    Oracle,
    Sponsor,
    Human,
}

impl AutonomousVerifierDimension {
    /// All seven dimensions in canonical order.
    pub const ALL: [Self; 7] = [
        Self::Workspace,
        Self::Credentials,
        Self::Harness,
        Self::Context,
        Self::Oracle,
        Self::Sponsor,
        Self::Human,
    ];

    /// Stable lowercase wire/audit token.
    #[must_use]
    pub const fn token(self) -> &'static str {
        match self {
            Self::Workspace => "workspace",
            Self::Credentials => "credentials",
            Self::Harness => "harness",
            Self::Context => "context",
            Self::Oracle => "oracle",
            Self::Sponsor => "sponsor",
            Self::Human => "human",
        }
    }

    /// Stable wire code point.
    #[must_use]
    pub const fn code_point(self) -> u8 {
        match self {
            Self::Workspace => 1,
            Self::Credentials => 2,
            Self::Harness => 3,
            Self::Context => 4,
            Self::Oracle => 5,
            Self::Sponsor => 6,
            Self::Human => 7,
        }
    }

    /// Decodes a wire code point, refusing unknown values.
    #[must_use]
    pub const fn from_code_point(code: u8) -> Option<Self> {
        match code {
            1 => Some(Self::Workspace),
            2 => Some(Self::Credentials),
            3 => Some(Self::Harness),
            4 => Some(Self::Context),
            5 => Some(Self::Oracle),
            6 => Some(Self::Sponsor),
            7 => Some(Self::Human),
            _ => None,
        }
    }

    /// Parses a canonical lowercase token.
    #[must_use]
    pub fn from_token(token: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|dim| dim.token() == token)
    }
}

/// Typed refusal returned whenever an [`AutonomousMergePolicy`] is invalid or
/// fails closed during evaluation.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum AutonomousMergeRefusal {
    /// Autonomous merge is disabled by default for this branch policy.
    DisabledByDefault { branch: RefName },
    /// Candidate target branch does not match this policy's ref pattern.
    BranchNotMatched {
        expected_pattern: String,
        observed_branch: RefName,
    },
    /// Policy definition itself is invalid or exceeds structural limits.
    InvalidPolicy { reason: String },
    /// Candidate diff contains a malformed, empty, or traversal path.
    InvalidChangedPath { path_lossy: String },
    /// Candidate touched an explicitly forbidden sensitive path.
    SensitivePathTouched { path: String, rule: String },
    /// Candidate touched a path outside the branch's explicit allowlist.
    PathOutsideAllowlist { path: String },
    /// Machine-classified verifier independence fell below the required floor.
    InsufficientVerifierIndependence {
        missing_dimensions: BTreeSet<AutonomousVerifierDimension>,
        required_count: u8,
        observed_count: u8,
    },
    /// Required exact-candidate CI check is missing.
    MissingRequiredCheck { check: AsciiSlug },
    /// Required CI check was recorded against a stale/different commit OID.
    StaleCandidateCheck {
        check: AsciiSlug,
        expected_commit: GitOid,
        observed_commit: GitOid,
    },
    /// Required exact-candidate CI check did not conclude `Success`.
    CheckDidNotSucceed {
        check: AsciiSlug,
        conclusion: StatusCheckConclusion,
    },
    /// Policy requires at least one deterministic exact-candidate CI check.
    NoDeterministicChecksConfigured,
    /// Sponsor principal has been revoked prior to landing.
    SponsorRevoked { sponsor: PrincipalId },
    /// Agent principal has been revoked prior to landing.
    AgentRevoked { agent: PrincipalId },
    /// Sponsor and agent cannot be the same identity for delegated autonomy.
    SelfSponsoredAgent { principal: PrincipalId },
    /// Capability snapshot or revocation epoch is invalid/stale.
    CapabilityEpochInvalid,
    /// Evidence-Carrying Change cryptographic commitments are invalid or missing.
    EccCommitmentInvalid,
    /// ECC subject commit or base head does not match the exact landing candidate.
    EccSubjectMismatch,
    /// Target branch tip moved between enqueue/preparation and CAS landing.
    TargetBranchMoved {
        expected_target_tip: GitOid,
        observed_target_tip: GitOid,
    },
    /// Repository policy epoch drifted between enqueue and CAS landing.
    PolicyEpochDrift {
        expected_policy_epoch: PolicyEpoch,
        observed_policy_epoch: PolicyEpoch,
    },
    /// Diff file count or line count exceeded policy blast-radius ceiling.
    DiffBudgetExceeded {
        changed_files: u32,
        max_changed_files: u32,
        changed_lines: u32,
        max_changed_lines: u32,
    },
    /// Autonomy budget consumed exceeded policy ceiling.
    AutonomyBudgetExceeded { used: u64, maximum: u64 },
    /// Unresolved security or compliance findings block autonomous landing.
    UnresolvedSecurityFindings { count: u64 },
    /// Rollback-ready RCR attribution metadata is absent.
    RollbackAttributionMissing,
    /// Explicit refusal when a caller attempts to authorize via a model score
    /// without satisfying deterministic checks (`AGENTS.md` §8).
    ModelScoreCannotAuthorize,
}

impl fmt::Display for AutonomousMergeRefusal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::DisabledByDefault { branch } => {
                write!(f, "autonomous merge is disabled by default for `{branch}`")
            }
            Self::BranchNotMatched {
                expected_pattern,
                observed_branch,
            } => write!(
                f,
                "branch `{observed_branch}` does not match autonomous merge pattern `{expected_pattern}`"
            ),
            Self::InvalidPolicy { reason } => {
                write!(f, "invalid autonomous merge policy: {reason}")
            }
            Self::InvalidChangedPath { path_lossy } => {
                write!(f, "malformed or unsafe changed path `{path_lossy}`")
            }
            Self::SensitivePathTouched { path, rule } => {
                write!(
                    f,
                    "autonomous merge refused: sensitive path `{path}` matched forbidden rule `{rule}`"
                )
            }
            Self::PathOutsideAllowlist { path } => {
                write!(
                    f,
                    "autonomous merge refused: path `{path}` is outside branch allowlist"
                )
            }
            Self::InsufficientVerifierIndependence {
                missing_dimensions,
                required_count,
                observed_count,
            } => write!(
                f,
                "autonomous merge refused: verifier independence below policy floor (observed {observed_count}/{required_count}, missing {missing_dimensions:?})"
            ),
            Self::MissingRequiredCheck { check } => {
                write!(
                    f,
                    "autonomous merge refused: missing exact-candidate CI check `{check}`"
                )
            }
            Self::StaleCandidateCheck {
                check,
                expected_commit,
                observed_commit,
            } => write!(
                f,
                "autonomous merge refused: stale check `{check}` bound to {observed_commit}, expected {expected_commit}"
            ),
            Self::CheckDidNotSucceed { check, conclusion } => {
                write!(
                    f,
                    "autonomous merge refused: exact-candidate check `{check}` concluded `{conclusion:?}`"
                )
            }
            Self::NoDeterministicChecksConfigured => write!(
                f,
                "autonomous merge refused: policy requires at least one deterministic exact-candidate check"
            ),
            Self::SponsorRevoked { sponsor } => {
                write!(
                    f,
                    "autonomous merge refused: sponsor `{sponsor}` is revoked"
                )
            }
            Self::AgentRevoked { agent } => {
                write!(f, "autonomous merge refused: agent `{agent}` is revoked")
            }
            Self::SelfSponsoredAgent { principal } => write!(
                f,
                "autonomous merge refused: agent `{principal}` cannot sponsor itself"
            ),
            Self::CapabilityEpochInvalid => write!(
                f,
                "autonomous merge refused: sponsor/agent capability snapshot or epoch is invalid"
            ),
            Self::EccCommitmentInvalid => write!(
                f,
                "autonomous merge refused: Evidence-Carrying Change commitments are not intact"
            ),
            Self::EccSubjectMismatch => write!(
                f,
                "autonomous merge refused: ECC subject commit or base head does not match landing candidate"
            ),
            Self::TargetBranchMoved {
                expected_target_tip,
                observed_target_tip,
            } => write!(
                f,
                "autonomous merge refused: target branch moved from {expected_target_tip} to {observed_target_tip}"
            ),
            Self::PolicyEpochDrift {
                expected_policy_epoch,
                observed_policy_epoch,
            } => write!(
                f,
                "autonomous merge refused: policy epoch drifted from {expected_policy_epoch} to {observed_policy_epoch}"
            ),
            Self::DiffBudgetExceeded {
                changed_files,
                max_changed_files,
                changed_lines,
                max_changed_lines,
            } => write!(
                f,
                "autonomous merge refused: diff budget exceeded (files {changed_files}/{max_changed_files}, lines {changed_lines}/{max_changed_lines})"
            ),
            Self::AutonomyBudgetExceeded { used, maximum } => write!(
                f,
                "autonomous merge refused: autonomy budget exceeded ({used}/{maximum})"
            ),
            Self::UnresolvedSecurityFindings { count } => write!(
                f,
                "autonomous merge refused: {count} unresolved security finding(s)"
            ),
            Self::RollbackAttributionMissing => write!(
                f,
                "autonomous merge refused: rollback-ready RCR attribution is required"
            ),
            Self::ModelScoreCannotAuthorize => write!(
                f,
                "autonomous merge refused: model/graph scores may never authorize a merge"
            ),
        }
    }
}

impl std::error::Error for AutonomousMergeRefusal {}

/// Mandatory safety guard switches enforced by [`AutonomousMergePolicy`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct AutonomousMergeSafetyGuards {
    /// Mandatory non-revoked sponsor & agent capability verification.
    pub require_non_revoked_sponsor_and_agent: bool,
    /// Mandatory rollback-ready RCR attribution.
    pub require_rollback_attribution: bool,
    /// Mandatory zero unresolved security/compliance findings.
    pub block_unresolved_findings: bool,
}

impl AutonomousMergeSafetyGuards {
    /// All mandatory fail-closed safety guards enabled.
    pub const ALL_ENABLED: Self = Self {
        require_non_revoked_sponsor_and_agent: true,
        require_rollback_attribution: true,
        block_unresolved_findings: true,
    };
}

/// Versioned, backward-compatible branch-protection autonomous-merge clause
/// (Plan §25.9). Disabled by default!
#[derive(Clone, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct AutonomousMergePolicy {
    /// Explicit opt-in switch; MUST default to `false`.
    pub enabled: bool,
    /// Protected branch ref pattern governed by this clause (e.g. `refs/heads/main`).
    pub branch_pattern: RefPattern,
    /// Allowed file-path patterns. Empty means all non-sensitive paths are
    /// denied unless explicitly allowed (fail-closed allowlist!).
    pub allowed_paths: BTreeSet<RefPattern>,
    /// Explicitly forbidden sensitive path patterns (evaluated BEFORE
    /// `allowed_paths`; always win over allowlist unless explicitly removed by
    /// break-glass admin policy change).
    pub forbidden_sensitive_paths: BTreeSet<RefPattern>,
    /// Explicitly forbidden exact filenames anywhere in the tree (e.g.
    /// `Cargo.lock`, `AGENTS.md`, `SECURITY_THREAT_MODEL.md`).
    pub forbidden_sensitive_basenames: BTreeSet<String>,
    /// Specific independence dimensions that MUST all be satisfied by the
    /// machine-classified external verifier.
    pub required_verifier_dimensions: BTreeSet<AutonomousVerifierDimension>,
    /// Minimum total number of independent verifier dimensions required (`>= 1`).
    pub min_independent_dimensions: u8,
    /// Required exact-candidate CI check names that MUST conclude `Success` for
    /// the exact candidate commit OID (non-empty when `enabled == true`).
    pub required_checks: BTreeSet<AsciiSlug>,
    /// Maximum changed files allowed in one autonomous landing (`>= 1`).
    pub max_changed_files: u32,
    /// Maximum changed lines (added + deleted) allowed in one autonomous landing.
    pub max_changed_lines: u32,
    /// Maximum autonomy budget units permitted for one landing.
    pub max_autonomy_budget: u64,
    /// Mandatory fail-closed safety guard switches.
    pub safety_guards: AutonomousMergeSafetyGuards,
}

impl AutonomousMergePolicy {
    /// Default built-in sensitive path patterns that always require human
    /// review unless explicitly exempted by an administrator policy update.
    pub fn default_sensitive_paths() -> Result<BTreeSet<RefPattern>, RefPatternRefusal> {
        let mut set = BTreeSet::new();
        for pat in [
            ".github/**",
            "registries/**",
            "docs/DEPENDENCY_AND_MEMORY_SAFETY_CONSTITUTION.md",
            "docs/NORMATIVE_PROTOCOL_CONTRACTS.md",
            "crates/fgit-policy/**",
            "crates/fgit-admission/**",
            "crates/fgit-agent/**",
        ] {
            set.insert(RefPattern::compile(pat)?);
        }
        Ok(set)
    }

    /// Default built-in sensitive basenames forbidden anywhere in the tree.
    #[must_use]
    pub fn default_sensitive_basenames() -> BTreeSet<String> {
        ["Cargo.lock", "AGENTS.md", "SECURITY_THREAT_MODEL.md"]
            .into_iter()
            .map(str::to_owned)
            .collect()
    }

    /// Default minimum verifier independence floor: distinct workspace,
    /// distinct harness/model, and independent oracle (3 dimensions).
    #[must_use]
    pub fn default_required_verifier_dimensions() -> BTreeSet<AutonomousVerifierDimension> {
        [
            AutonomousVerifierDimension::Workspace,
            AutonomousVerifierDimension::Harness,
            AutonomousVerifierDimension::Oracle,
        ]
        .into_iter()
        .collect()
    }

    /// Creates a **disabled-by-default** autonomous-merge clause for `branch_pattern`.
    pub fn disabled_default(branch_pattern: RefPattern) -> Result<Self, RefPatternRefusal> {
        Ok(Self {
            enabled: false,
            branch_pattern,
            allowed_paths: BTreeSet::new(),
            forbidden_sensitive_paths: Self::default_sensitive_paths()?,
            forbidden_sensitive_basenames: Self::default_sensitive_basenames(),
            required_verifier_dimensions: Self::default_required_verifier_dimensions(),
            min_independent_dimensions: 3,
            required_checks: BTreeSet::new(),
            max_changed_files: 32,
            max_changed_lines: 1_500,
            max_autonomy_budget: 1_000,
            safety_guards: AutonomousMergeSafetyGuards::ALL_ENABLED,
        })
    }

    /// Validates all structural ceilings and fail-closed invariants.
    pub fn validate(&self) -> Result<(), AutonomousMergeRefusal> {
        if self.allowed_paths.len() > MAX_AUTONOMOUS_PATH_PATTERNS {
            return Err(AutonomousMergeRefusal::InvalidPolicy {
                reason: format!(
                    "allowed_paths exceeds ceiling {}",
                    MAX_AUTONOMOUS_PATH_PATTERNS
                ),
            });
        }
        if self.forbidden_sensitive_paths.len() > MAX_AUTONOMOUS_PATH_PATTERNS {
            return Err(AutonomousMergeRefusal::InvalidPolicy {
                reason: format!(
                    "forbidden_sensitive_paths exceeds ceiling {}",
                    MAX_AUTONOMOUS_PATH_PATTERNS
                ),
            });
        }
        if self.forbidden_sensitive_basenames.len() > MAX_AUTONOMOUS_SENSITIVE_BASENAMES {
            return Err(AutonomousMergeRefusal::InvalidPolicy {
                reason: format!(
                    "forbidden_sensitive_basenames exceeds ceiling {}",
                    MAX_AUTONOMOUS_SENSITIVE_BASENAMES
                ),
            });
        }
        for name in &self.forbidden_sensitive_basenames {
            if name.is_empty()
                || name.len() > MAX_AUTONOMOUS_PATH_BYTES
                || name.contains('/')
                || name.contains('\0')
                || name == "."
                || name == ".."
            {
                return Err(AutonomousMergeRefusal::InvalidPolicy {
                    reason: format!("invalid sensitive basename `{name}`"),
                });
            }
        }
        if self.required_checks.len() > MAX_AUTONOMOUS_REQUIRED_CHECKS {
            return Err(AutonomousMergeRefusal::InvalidPolicy {
                reason: format!(
                    "required_checks exceeds ceiling {}",
                    MAX_AUTONOMOUS_REQUIRED_CHECKS
                ),
            });
        }
        if self.min_independent_dimensions > 7 {
            return Err(AutonomousMergeRefusal::InvalidPolicy {
                reason: "min_independent_dimensions cannot exceed 7".to_owned(),
            });
        }
        if self.enabled {
            if self.allowed_paths.is_empty() {
                return Err(AutonomousMergeRefusal::InvalidPolicy {
                    reason: "enabled autonomous merge policy must declare explicit allowed_paths"
                        .to_owned(),
                });
            }
            if self.required_checks.is_empty() {
                return Err(AutonomousMergeRefusal::NoDeterministicChecksConfigured);
            }
            if self.min_independent_dimensions == 0 && self.required_verifier_dimensions.is_empty()
            {
                return Err(AutonomousMergeRefusal::InvalidPolicy {
                    reason: "enabled autonomous merge policy must require at least 1 independent verifier dimension".to_owned(),
                });
            }
            if self.max_changed_files == 0 || self.max_changed_lines == 0 {
                return Err(AutonomousMergeRefusal::InvalidPolicy {
                    reason: "max_changed_files and max_changed_lines must be positive".to_owned(),
                });
            }
            if !self.safety_guards.require_non_revoked_sponsor_and_agent {
                return Err(AutonomousMergeRefusal::InvalidPolicy {
                    reason: "non-revoked sponsor & agent check is mandatory when autonomous merge is enabled".to_owned(),
                });
            }
            if !self.safety_guards.require_rollback_attribution {
                return Err(AutonomousMergeRefusal::InvalidPolicy {
                    reason: "rollback-ready RCR attribution is mandatory when autonomous merge is enabled".to_owned(),
                });
            }
        }
        Ok(())
    }

    /// Canonical binary encoding via `fgit_codec::Encoder`.
    pub fn encode_canonical(&self) -> Result<Vec<u8>, CodecRefusal> {
        let mut enc = Encoder::new();
        enc.write_bytes("autonomous_merge_policy.magic", POLICY_MAGIC)?;
        enc.write_scalar(AUTONOMOUS_MERGE_POLICY_SCHEMA_VERSION);
        enc.write_bool(self.enabled);
        enc.write_text(
            "autonomous_merge_policy.branch_pattern",
            self.branch_pattern.as_str(),
        )?;
        let allowed_vec: Vec<&RefPattern> = self.allowed_paths.iter().collect();
        enc.write_canonical_set(
            "autonomous_merge_policy.allowed_paths",
            &allowed_vec,
            |out, pat| out.write_text("allowed_path", pat.as_str()),
        )?;
        let sens_vec: Vec<&RefPattern> = self.forbidden_sensitive_paths.iter().collect();
        enc.write_canonical_set(
            "autonomous_merge_policy.forbidden_sensitive_paths",
            &sens_vec,
            |out, pat| out.write_text("sensitive_path", pat.as_str()),
        )?;
        let base_vec: Vec<&String> = self.forbidden_sensitive_basenames.iter().collect();
        enc.write_canonical_set(
            "autonomous_merge_policy.forbidden_sensitive_basenames",
            &base_vec,
            |out, name| out.write_text("sensitive_basename", name.as_str()),
        )?;
        let dims_vec: Vec<AutonomousVerifierDimension> =
            self.required_verifier_dimensions.iter().copied().collect();
        enc.write_canonical_set(
            "autonomous_merge_policy.required_verifier_dimensions",
            &dims_vec,
            |out, dim| {
                out.write_raw_byte(dim.code_point());
                Ok(())
            },
        )?;
        enc.write_raw_byte(self.min_independent_dimensions);
        let checks_vec: Vec<AsciiSlug> = self.required_checks.iter().copied().collect();
        enc.write_canonical_set(
            "autonomous_merge_policy.required_checks",
            &checks_vec,
            |out, chk| out.write_text("required_check", chk.as_str()),
        )?;
        enc.write_scalar(self.max_changed_files);
        enc.write_scalar(self.max_changed_lines);
        enc.write_scalar(self.max_autonomy_budget);
        enc.write_bool(self.safety_guards.require_non_revoked_sponsor_and_agent);
        enc.write_bool(self.safety_guards.require_rollback_attribution);
        enc.write_bool(self.safety_guards.block_unresolved_findings);
        let bytes = enc.into_bytes();
        if bytes.len() > MAX_AUTONOMOUS_POLICY_FRAME_BYTES {
            return Err(CodecRefusal::LengthBoundExceeded {
                field: "autonomous_merge_policy.frame_bytes",
                observed: bytes.len() as u64,
                limit: MAX_AUTONOMOUS_POLICY_FRAME_BYTES as u64,
            });
        }
        Ok(bytes)
    }

    /// Canonical binary decoder with strict pre-allocation ceiling.
    pub fn decode_canonical(frame: &[u8]) -> Result<Self, CodecRefusal> {
        if frame.len() > MAX_AUTONOMOUS_POLICY_FRAME_BYTES {
            return Err(CodecRefusal::LengthBoundExceeded {
                field: "autonomous_merge_policy.frame_bytes",
                observed: frame.len() as u64,
                limit: MAX_AUTONOMOUS_POLICY_FRAME_BYTES as u64,
            });
        }
        let mut dec = Decoder::new(frame, fgit_codec::DecodeLimits::DEFAULT);
        let magic = dec.read_bytes("autonomous_merge_policy.magic")?;
        if magic != POLICY_MAGIC {
            let mut observed = [0_u8; 4];
            for (dst, src) in observed.iter_mut().zip(magic.iter()) {
                *dst = *src;
            }
            return Err(CodecRefusal::MagicUnrecognized { observed });
        }
        let version = dec.read_scalar::<u16>("autonomous_merge_policy.schema_version")?;
        if version != AUTONOMOUS_MERGE_POLICY_SCHEMA_VERSION {
            return Err(CodecRefusal::SchemaMajorUnsupported {
                domain: Box::from("frankengit/autonomous-merge-policy/v1"),
                observed: version,
                supported: AUTONOMOUS_MERGE_POLICY_SCHEMA_VERSION,
            });
        }
        let enabled = dec.read_bool("autonomous_merge_policy.enabled")?;
        let branch_offset = dec.offset();
        let branch_str = dec.read_text("autonomous_merge_policy.branch_pattern")?;
        let branch_pattern =
            RefPattern::compile(branch_str).map_err(|_| CodecRefusal::VariantUnknown {
                field: "autonomous_merge_policy.branch_pattern",
                observed: 0,
                offset: branch_offset,
            })?;

        let allowed_paths =
            dec.read_canonical_set("autonomous_merge_policy.allowed_paths", |input| {
                let off = input.offset();
                let s = input.read_text("allowed_path")?;
                RefPattern::compile(s).map_err(|_| CodecRefusal::VariantUnknown {
                    field: "allowed_path",
                    observed: 0,
                    offset: off,
                })
            })?;
        if allowed_paths.len() > MAX_AUTONOMOUS_PATH_PATTERNS {
            return Err(CodecRefusal::CountBoundExceeded {
                field: "autonomous_merge_policy.allowed_paths",
                observed: allowed_paths.len() as u64,
                limit: MAX_AUTONOMOUS_PATH_PATTERNS as u64,
            });
        }

        let forbidden_sensitive_paths = dec.read_canonical_set(
            "autonomous_merge_policy.forbidden_sensitive_paths",
            |input| {
                let off = input.offset();
                let s = input.read_text("sensitive_path")?;
                RefPattern::compile(s).map_err(|_| CodecRefusal::VariantUnknown {
                    field: "sensitive_path",
                    observed: 0,
                    offset: off,
                })
            },
        )?;
        if forbidden_sensitive_paths.len() > MAX_AUTONOMOUS_PATH_PATTERNS {
            return Err(CodecRefusal::CountBoundExceeded {
                field: "autonomous_merge_policy.forbidden_sensitive_paths",
                observed: forbidden_sensitive_paths.len() as u64,
                limit: MAX_AUTONOMOUS_PATH_PATTERNS as u64,
            });
        }

        let forbidden_sensitive_basenames = dec.read_canonical_set(
            "autonomous_merge_policy.forbidden_sensitive_basenames",
            |input| Ok(input.read_text("sensitive_basename")?.to_owned()),
        )?;
        if forbidden_sensitive_basenames.len() > MAX_AUTONOMOUS_SENSITIVE_BASENAMES {
            return Err(CodecRefusal::CountBoundExceeded {
                field: "autonomous_merge_policy.forbidden_sensitive_basenames",
                observed: forbidden_sensitive_basenames.len() as u64,
                limit: MAX_AUTONOMOUS_SENSITIVE_BASENAMES as u64,
            });
        }

        let required_verifier_dimensions = dec.read_canonical_set(
            "autonomous_merge_policy.required_verifier_dimensions",
            |input| {
                let off = input.offset();
                let code = input.read_raw_byte("verifier_dimension")?;
                AutonomousVerifierDimension::from_code_point(code).ok_or(
                    CodecRefusal::VariantUnknown {
                        field: "verifier_dimension",
                        observed: u32::from(code),
                        offset: off,
                    },
                )
            },
        )?;
        let min_independent_dimensions =
            dec.read_raw_byte("autonomous_merge_policy.min_independent_dimensions")?;

        let required_checks =
            dec.read_canonical_set("autonomous_merge_policy.required_checks", |input| {
                let bytes = input.read_bytes("required_check")?;
                AsciiSlug::try_new("required_check", bytes).map_err(CodecRefusal::from)
            })?;
        if required_checks.len() > MAX_AUTONOMOUS_REQUIRED_CHECKS {
            return Err(CodecRefusal::CountBoundExceeded {
                field: "autonomous_merge_policy.required_checks",
                observed: required_checks.len() as u64,
                limit: MAX_AUTONOMOUS_REQUIRED_CHECKS as u64,
            });
        }

        let max_changed_files =
            dec.read_scalar::<u32>("autonomous_merge_policy.max_changed_files")?;
        let max_changed_lines =
            dec.read_scalar::<u32>("autonomous_merge_policy.max_changed_lines")?;
        let max_autonomy_budget =
            dec.read_scalar::<u64>("autonomous_merge_policy.max_autonomy_budget")?;
        let require_non_revoked_sponsor_and_agent =
            dec.read_bool("autonomous_merge_policy.require_non_revoked_sponsor_and_agent")?;
        let require_rollback_attribution =
            dec.read_bool("autonomous_merge_policy.require_rollback_attribution")?;
        let block_unresolved_findings =
            dec.read_bool("autonomous_merge_policy.block_unresolved_findings")?;
        dec.finish()?;

        Ok(Self {
            enabled,
            branch_pattern,
            allowed_paths: allowed_paths.into_iter().collect(),
            forbidden_sensitive_paths: forbidden_sensitive_paths.into_iter().collect(),
            forbidden_sensitive_basenames: forbidden_sensitive_basenames.into_iter().collect(),
            required_verifier_dimensions: required_verifier_dimensions.into_iter().collect(),
            min_independent_dimensions,
            required_checks: required_checks.into_iter().collect(),
            max_changed_files,
            max_changed_lines,
            max_autonomy_budget,
            safety_guards: AutonomousMergeSafetyGuards {
                require_non_revoked_sponsor_and_agent,
                require_rollback_attribution,
                block_unresolved_findings,
            },
        })
    }

    /// Deterministic SHA-256 commitment over the canonical policy bytes.
    pub fn canonical_digest(&self) -> Result<[u8; 32], CodecRefusal> {
        Ok(sha256_digest(&self.encode_canonical()?))
    }
}

/// Exact-candidate CI check observation bound to one specific commit OID.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CandidateCheckObservation {
    pub commit: GitOid,
    pub conclusion: StatusCheckConclusion,
}

/// Principal revocation and capability-epoch status observed at the exact
/// landing authority basis.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AutonomousPrincipalCredentials {
    pub sponsor_revoked: bool,
    pub agent_revoked: bool,
    pub capability_epoch_valid: bool,
}

/// Structured, machine-verified facts evaluated against an
/// [`AutonomousMergePolicy`] at the exact authority-head CAS landing basis.
///
/// Notice that PR body text, commit prose, and model/graph confidence scores
/// can NEVER satisfy any predicate. `advisory_model_score_ppm` is recorded
/// solely to enforce that model scores never substitute for deterministic
/// evidence (`AGENTS.md` §8).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AutonomousMergeCandidateFacts {
    pub target_branch: RefName,
    pub expected_target_tip: GitOid,
    pub observed_target_tip: GitOid,
    pub candidate_commit: GitOid,
    pub expected_policy_epoch: PolicyEpoch,
    pub observed_policy_epoch: PolicyEpoch,
    /// Native tree-to-tree changed file paths computed from Git objects (never
    /// trusted from PR body or caller summary prose).
    pub changed_paths: Vec<Vec<u8>>,
    /// Total changed lines (added + deleted) computed from native Git diff.
    pub changed_lines: u32,
    /// Autonomy budget consumed by the agent intent run.
    pub autonomy_budget_used: u64,
    pub sponsor_principal: PrincipalId,
    pub agent_principal: PrincipalId,
    /// Live sponsor/agent revocation and capability-epoch state.
    pub credentials: AutonomousPrincipalCredentials,
    /// Cryptographic digest of the verified `EvidenceCarryingChange` / external
    /// verifier attestation envelope.
    pub ecc_commitment_digest: [u8; 32],
    pub ecc_commitments_intact: bool,
    pub ecc_subject_commit: GitOid,
    pub ecc_base_head: GitOid,
    /// Machine-classified independence dimensions derived by comparing
    /// producer `PartyFacts` against external verifier `PartyFacts`.
    pub verifier_independent_dimensions: BTreeSet<AutonomousVerifierDimension>,
    /// Exact-candidate CI checks observed for this candidate.
    pub exact_candidate_checks: BTreeMap<AsciiSlug, CandidateCheckObservation>,
    pub unresolved_security_findings: u64,
    pub rollback_rcr_attribution_ready: bool,
    /// Optional advisory model confidence score in parts-per-million (`0..=1_000_000`).
    /// Structurally NON-AUTHORITATIVE: never grants admission or waives checks!
    pub advisory_model_score_ppm: Option<u32>,
    /// Flag recording whether caller explicitly tried to request model-score-only
    /// authorization bypass (always refused with [`AutonomousMergeRefusal::ModelScoreCannotAuthorize`]).
    pub attempted_model_score_override: bool,
}

/// Deterministic, cryptographically committed audit receipt produced ONLY when
/// every precondition in [`AutonomousMergePolicy`] holds.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AutonomousMergeDecisionReceipt {
    pub policy_digest: [u8; 32],
    pub receipt_digest: [u8; 32],
    pub target_branch: RefName,
    pub target_tip_before: GitOid,
    pub candidate_commit: GitOid,
    pub policy_epoch: PolicyEpoch,
    pub sponsor_principal: PrincipalId,
    pub agent_principal: PrincipalId,
    pub ecc_commitment_digest: [u8; 32],
    pub verified_dimensions: BTreeSet<AutonomousVerifierDimension>,
    pub verified_checks: BTreeSet<AsciiSlug>,
    pub changed_files: u32,
    pub changed_lines: u32,
    pub autonomy_budget_used: u64,
}

fn validate_and_extract_basename(raw_path: &[u8]) -> Result<(&str, &str), AutonomousMergeRefusal> {
    let lossy = String::from_utf8_lossy(raw_path).into_owned();
    if raw_path.is_empty() || raw_path.len() > MAX_AUTONOMOUS_PATH_BYTES || raw_path.contains(&0) {
        return Err(AutonomousMergeRefusal::InvalidChangedPath { path_lossy: lossy });
    }
    let path_str =
        core::str::from_utf8(raw_path).map_err(|_| AutonomousMergeRefusal::InvalidChangedPath {
            path_lossy: lossy.clone(),
        })?;
    if path_str.starts_with('/') || path_str.ends_with('/') {
        return Err(AutonomousMergeRefusal::InvalidChangedPath { path_lossy: lossy });
    }
    let mut basename = "";
    for seg in path_str.split('/') {
        if seg.is_empty() || seg == "." || seg == ".." || seg.contains('\\') {
            return Err(AutonomousMergeRefusal::InvalidChangedPath { path_lossy: lossy });
        }
        basename = seg;
    }
    Ok((path_str, basename))
}

/// Pure, deterministic, fail-closed evaluator for Plan §25.9 autonomous merge.
///
/// Never consults untrusted PR body text, wall-clock ambient time, or model
/// confidence scores. Every refusal names the exact violated invariant.
pub fn evaluate_autonomous_merge(
    policy: &AutonomousMergePolicy,
    facts: &AutonomousMergeCandidateFacts,
) -> Result<AutonomousMergeDecisionReceipt, AutonomousMergeRefusal> {
    if facts.attempted_model_score_override {
        return Err(AutonomousMergeRefusal::ModelScoreCannotAuthorize);
    }
    if !policy.enabled {
        return Err(AutonomousMergeRefusal::DisabledByDefault {
            branch: facts.target_branch.clone(),
        });
    }
    policy.validate()?;

    if !policy
        .branch_pattern
        .matches(facts.target_branch.as_bytes())
    {
        return Err(AutonomousMergeRefusal::BranchNotMatched {
            expected_pattern: policy.branch_pattern.as_str().to_owned(),
            observed_branch: facts.target_branch.clone(),
        });
    }

    // 1. Exact target branch tip and policy epoch basis guards.
    if facts.observed_target_tip != facts.expected_target_tip {
        return Err(AutonomousMergeRefusal::TargetBranchMoved {
            expected_target_tip: facts.expected_target_tip,
            observed_target_tip: facts.observed_target_tip,
        });
    }
    if facts.observed_policy_epoch != facts.expected_policy_epoch {
        return Err(AutonomousMergeRefusal::PolicyEpochDrift {
            expected_policy_epoch: facts.expected_policy_epoch,
            observed_policy_epoch: facts.observed_policy_epoch,
        });
    }

    // 2. Non-revoked sponsor + agent capability verification.
    if facts.sponsor_principal == facts.agent_principal {
        return Err(AutonomousMergeRefusal::SelfSponsoredAgent {
            principal: facts.agent_principal,
        });
    }
    if policy.safety_guards.require_non_revoked_sponsor_and_agent {
        if facts.credentials.sponsor_revoked {
            return Err(AutonomousMergeRefusal::SponsorRevoked {
                sponsor: facts.sponsor_principal,
            });
        }
        if facts.credentials.agent_revoked {
            return Err(AutonomousMergeRefusal::AgentRevoked {
                agent: facts.agent_principal,
            });
        }
        if !facts.credentials.capability_epoch_valid {
            return Err(AutonomousMergeRefusal::CapabilityEpochInvalid);
        }
    }

    // 3. Evidence-Carrying Change commitment and subject binding.
    if !facts.ecc_commitments_intact || facts.ecc_commitment_digest == [0_u8; 32] {
        return Err(AutonomousMergeRefusal::EccCommitmentInvalid);
    }
    if facts.ecc_subject_commit != facts.candidate_commit
        || facts.ecc_base_head != facts.expected_target_tip
    {
        return Err(AutonomousMergeRefusal::EccSubjectMismatch);
    }

    // 4. Machine-classified verifier independence floor.
    let missing_dimensions: BTreeSet<AutonomousVerifierDimension> = policy
        .required_verifier_dimensions
        .difference(&facts.verifier_independent_dimensions)
        .copied()
        .collect();
    let observed_count =
        u8::try_from(facts.verifier_independent_dimensions.len()).unwrap_or(u8::MAX);
    if !missing_dimensions.is_empty() || observed_count < policy.min_independent_dimensions {
        return Err(AutonomousMergeRefusal::InsufficientVerifierIndependence {
            missing_dimensions,
            required_count: policy.min_independent_dimensions,
            observed_count,
        });
    }

    // 5. Diff blast-radius and autonomy budgets.
    if facts.changed_paths.len() > MAX_AUTONOMOUS_CHANGED_PATHS {
        return Err(AutonomousMergeRefusal::DiffBudgetExceeded {
            changed_files: u32::try_from(facts.changed_paths.len()).unwrap_or(u32::MAX),
            max_changed_files: policy.max_changed_files,
            changed_lines: facts.changed_lines,
            max_changed_lines: policy.max_changed_lines,
        });
    }
    let changed_files = u32::try_from(facts.changed_paths.len()).unwrap_or(u32::MAX);
    if changed_files > policy.max_changed_files || facts.changed_lines > policy.max_changed_lines {
        return Err(AutonomousMergeRefusal::DiffBudgetExceeded {
            changed_files,
            max_changed_files: policy.max_changed_files,
            changed_lines: facts.changed_lines,
            max_changed_lines: policy.max_changed_lines,
        });
    }
    if facts.autonomy_budget_used > policy.max_autonomy_budget {
        return Err(AutonomousMergeRefusal::AutonomyBudgetExceeded {
            used: facts.autonomy_budget_used,
            maximum: policy.max_autonomy_budget,
        });
    }

    // 6. Sensitive-path exclusion (always wins!) and explicit allowlist check.
    let mut sorted_paths = facts.changed_paths.clone();
    sorted_paths.sort_unstable();
    sorted_paths.dedup();
    for raw_path in &sorted_paths {
        let (path_str, basename) = validate_and_extract_basename(raw_path)?;
        if policy.forbidden_sensitive_basenames.contains(basename) {
            return Err(AutonomousMergeRefusal::SensitivePathTouched {
                path: path_str.to_owned(),
                rule: format!("basename:{basename}"),
            });
        }
        for sens in &policy.forbidden_sensitive_paths {
            if sens.matches(raw_path) {
                return Err(AutonomousMergeRefusal::SensitivePathTouched {
                    path: path_str.to_owned(),
                    rule: sens.as_str().to_owned(),
                });
            }
        }
        let allowed = policy.allowed_paths.iter().any(|pat| pat.matches(raw_path));
        if !allowed {
            return Err(AutonomousMergeRefusal::PathOutsideAllowlist {
                path: path_str.to_owned(),
            });
        }
    }

    // 7. Exact-candidate CI checks (ZERO tolerance for stale-tip checks or non-Success).
    if policy.required_checks.is_empty() {
        return Err(AutonomousMergeRefusal::NoDeterministicChecksConfigured);
    }
    for req_check in &policy.required_checks {
        let Some(obs) = facts.exact_candidate_checks.get(req_check) else {
            return Err(AutonomousMergeRefusal::MissingRequiredCheck { check: *req_check });
        };
        if obs.commit != facts.candidate_commit {
            return Err(AutonomousMergeRefusal::StaleCandidateCheck {
                check: *req_check,
                expected_commit: facts.candidate_commit,
                observed_commit: obs.commit,
            });
        }
        if obs.conclusion != StatusCheckConclusion::Success {
            return Err(AutonomousMergeRefusal::CheckDidNotSucceed {
                check: *req_check,
                conclusion: obs.conclusion,
            });
        }
    }

    // 8. Unresolved security findings & rollback attribution.
    if policy.safety_guards.block_unresolved_findings && facts.unresolved_security_findings > 0 {
        return Err(AutonomousMergeRefusal::UnresolvedSecurityFindings {
            count: facts.unresolved_security_findings,
        });
    }
    if policy.safety_guards.require_rollback_attribution && !facts.rollback_rcr_attribution_ready {
        return Err(AutonomousMergeRefusal::RollbackAttributionMissing);
    }

    let policy_digest =
        policy
            .canonical_digest()
            .map_err(|_| AutonomousMergeRefusal::InvalidPolicy {
                reason: "failed to compute canonical autonomous policy digest".to_owned(),
            })?;

    // Compute deterministic domain-separated receipt digest committing every
    // verified admission input (explicitly excluding any advisory model score!).
    let mut preimage = Vec::with_capacity(256);
    preimage.extend_from_slice(RECEIPT_DOMAIN);
    preimage.extend_from_slice(&policy_digest);
    preimage.extend_from_slice(facts.target_branch.as_bytes());
    preimage.push(0);
    preimage.extend_from_slice(facts.expected_target_tip.as_bytes());
    preimage.extend_from_slice(facts.candidate_commit.as_bytes());
    preimage.extend_from_slice(&facts.observed_policy_epoch.get().to_be_bytes());
    preimage.extend_from_slice(facts.sponsor_principal.as_bytes());
    preimage.extend_from_slice(facts.agent_principal.as_bytes());
    preimage.extend_from_slice(&facts.ecc_commitment_digest);
    for dim in &facts.verifier_independent_dimensions {
        preimage.push(dim.code_point());
    }
    preimage.push(0xFF);
    for chk in &policy.required_checks {
        preimage.extend_from_slice(chk.as_bytes());
        preimage.push(0);
    }
    preimage.extend_from_slice(&changed_files.to_be_bytes());
    preimage.extend_from_slice(&facts.changed_lines.to_be_bytes());
    preimage.extend_from_slice(&facts.autonomy_budget_used.to_be_bytes());
    let receipt_digest = sha256_digest(&preimage);

    Ok(AutonomousMergeDecisionReceipt {
        policy_digest,
        receipt_digest,
        target_branch: facts.target_branch.clone(),
        target_tip_before: facts.expected_target_tip,
        candidate_commit: facts.candidate_commit,
        policy_epoch: facts.observed_policy_epoch,
        sponsor_principal: facts.sponsor_principal,
        agent_principal: facts.agent_principal,
        ecc_commitment_digest: facts.ecc_commitment_digest,
        verified_dimensions: facts.verifier_independent_dimensions.clone(),
        verified_checks: policy.required_checks.clone(),
        changed_files,
        changed_lines: facts.changed_lines,
        autonomy_budget_used: facts.autonomy_budget_used,
    })
}
