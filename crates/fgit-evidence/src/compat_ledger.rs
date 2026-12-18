//! Executable compatibility-ledger generator and FG-055 release-claim gate (`FG-090`).
//!
//! `docs/GIT_COMPATIBILITY_MATRIX.md` declares the 57 target compatibility
//! surfaces across Git semantics, ATP-Git, and Forge/ecosystem cohorts, and
//! `registries/compatibility_ledger.tsv` pins each row to its stable `GCM-NNN`
//! identifier, claiming release profiles, executable producer suites, Tier A
//! bindings, and registered accepted divergences.
//!
//! Neither file stores compatibility verdicts. This module computes every row's
//! current [`CompatStatus`] strictly from supplied executable [`ProducerVerdict`]
//! artifacts bound to an exact source revision, toolchain, oracle/client
//! identity, and [`ReleaseProfile`]:
//!
//! - Exact row-set equality is enforced between `docs/GIT_COMPATIBILITY_MATRIX.md`,
//!   `registries/compatibility_ledger.tsv`, and any generated or checked-in
//!   projection: duplicate, missing, or orphan rows fail closed.
//! - Task/bead closure NEVER promotes a row; only passing verdicts from every
//!   required producer on the exact target revision, toolchain, and profile can
//!   promote a row to [`CompatStatus::Present`] or
//!   [`CompatStatus::AcceptedDivergence`].
//! - Any regression, zero-run verdict, missing required corpus, unregistered
//!   divergence, stale revision, wrong toolchain, or wrong profile demotes the
//!   row and blocks release-claim emission through `fgit-claim` and
//!   [`EvidenceRecord`] (`FG-055`).
//! - Planned, experimental, and explicitly out-of-scope rows remain visible in
//!   every generated ledger and do not block a release profile that does not
//!   claim them.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::fmt::Write as _;

use fgit_claim::{ClaimRank, validate_justification};
use fgit_crypto::{Digest, DigestAlgorithm, DigestBytes, sha256_digest};

use crate::{
    EvidenceArtifact, EvidenceContext, EvidenceRecord, EvidenceRecordBody, EvidenceRefusal,
    EvidenceText, ReplayCompleteness,
};

/// Expected registry header marker for `registries/compatibility_ledger.tsv`.
pub const COMPAT_LEDGER_MARKER: &str = "# franken-registry-v1";

/// Exact column headers required in `registries/compatibility_ledger.tsv`.
pub const COMPAT_LEDGER_HEADER: [&str; 11] = [
    "id",
    "section",
    "surface",
    "target_status",
    "cohort",
    "release_profiles",
    "producer_suites",
    "tier_a_binding",
    "accepted_divergences",
    "owning_bead",
    "status",
];

/// Closed table sections parsed from `docs/GIT_COMPATIBILITY_MATRIX.md`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum MatrixSection {
    /// `## Git transport, object, and repository semantics`
    GitSemantics,
    /// `## Native ATP-Git transport`
    AtpGit,
    /// `## Forge and ecosystem surfaces`
    ForgeEcosystem,
}

impl MatrixSection {
    /// Stable lowercase registry token.
    #[must_use]
    pub const fn tag(self) -> &'static str {
        match self {
            Self::GitSemantics => "git_semantics",
            Self::AtpGit => "atp_git",
            Self::ForgeEcosystem => "forge_ecosystem",
        }
    }

    /// Exact Markdown heading in `docs/GIT_COMPATIBILITY_MATRIX.md`.
    #[must_use]
    pub const fn heading(self) -> &'static str {
        match self {
            Self::GitSemantics => "Git transport, object, and repository semantics",
            Self::AtpGit => "Native ATP-Git transport",
            Self::ForgeEcosystem => "Forge and ecosystem surfaces",
        }
    }

    /// Parses a registry section token.
    #[must_use]
    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim() {
            "git_semantics" => Some(Self::GitSemantics),
            "atp_git" => Some(Self::AtpGit),
            "forge_ecosystem" => Some(Self::ForgeEcosystem),
            _ => None,
        }
    }

    /// Parses a Markdown section heading from `docs/GIT_COMPATIBILITY_MATRIX.md`.
    #[must_use]
    pub fn from_heading(heading: &str) -> Option<Self> {
        match heading.trim() {
            "Git transport, object, and repository semantics" => Some(Self::GitSemantics),
            "Native ATP-Git transport" => Some(Self::AtpGit),
            "Forge and ecosystem surfaces" => Some(Self::ForgeEcosystem),
            _ => None,
        }
    }
}

impl fmt::Display for MatrixSection {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.tag())
    }
}

/// Closed base target status declared in `docs/GIT_COMPATIBILITY_MATRIX.md`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum TargetStatusBase {
    /// Required for V1 release compatibility.
    RequiredV1,
    /// Planned for a later milestone.
    Planned,
    /// Experimental surface in V1 (not required unless explicitly claimed).
    ExperimentalV1,
    /// Experimental surface deferred past V1.
    ExperimentalLater,
    /// Explicitly out of scope permanently.
    ExplicitlyOutOfScope,
    /// Explicitly out of scope for V1.
    ExplicitlyOutOfScopeV1,
}

impl TargetStatusBase {
    /// Stable token prefix in `docs/GIT_COMPATIBILITY_MATRIX.md`.
    #[must_use]
    pub const fn tag(self) -> &'static str {
        match self {
            Self::RequiredV1 => "required-v1",
            Self::Planned => "planned",
            Self::ExperimentalV1 => "experimental-v1",
            Self::ExperimentalLater => "experimental-later",
            Self::ExplicitlyOutOfScope => "explicitly-out-of-scope",
            Self::ExplicitlyOutOfScopeV1 => "explicitly-out-of-scope-v1",
        }
    }

    /// Whether this target status represents a non-V1-required surface
    /// (planned, experimental, or explicitly out-of-scope).
    #[must_use]
    pub const fn is_planned_or_unsupported(self) -> bool {
        !matches!(self, Self::RequiredV1)
    }

    /// Parses the leading base target token from a matrix cell value.
    #[must_use]
    pub fn parse_prefix(raw: &str) -> Option<(Self, Option<String>)> {
        let trimmed = raw.trim();
        let mut parts = trimmed.splitn(2, ' ');
        let base = match parts.next()? {
            "required-v1" => Self::RequiredV1,
            "planned" => Self::Planned,
            "experimental-v1" => Self::ExperimentalV1,
            "experimental-later" => Self::ExperimentalLater,
            "explicitly-out-of-scope" => Self::ExplicitlyOutOfScope,
            "explicitly-out-of-scope-v1" => Self::ExplicitlyOutOfScopeV1,
            _ => return None,
        };
        let qualifier = parts
            .next()
            .map(str::trim)
            .filter(|q| !q.is_empty())
            .map(str::to_owned);
        Some((base, qualifier))
    }
}

impl fmt::Display for TargetStatusBase {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.tag())
    }
}

/// Closed release profiles that may claim rows in the compatibility ledger.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ReleaseProfile {
    /// Single-node, single-tenant pre-1.0 release profile (`docs/SINGLE_NODE_RELEASE_PROFILE.md`).
    SingleNode,
    /// Full V1 release profile (`frankengit-fg091-release-gate-vem2`).
    V1Full,
}

impl ReleaseProfile {
    /// Stable profile token.
    #[must_use]
    pub const fn tag(self) -> &'static str {
        match self {
            Self::SingleNode => "single-node",
            Self::V1Full => "v1-full",
        }
    }

    /// Parses a release profile token.
    #[must_use]
    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim() {
            "single-node" => Some(Self::SingleNode),
            "v1-full" => Some(Self::V1Full),
            _ => None,
        }
    }
}

impl fmt::Display for ReleaseProfile {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.tag())
    }
}

/// Closed compatibility cohort taxonomy matching FG-090 deliverables.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum CompatCohort {
    Object,
    Pack,
    Upload,
    Receive,
    Diff,
    Ssh,
    Lfs,
    Notes,
    Submodules,
    Workflows,
    Tags,
    Atp,
    Forge,
    OutOfScope,
    PlannedOther,
}

impl CompatCohort {
    /// Stable cohort token.
    #[must_use]
    pub const fn tag(self) -> &'static str {
        match self {
            Self::Object => "object",
            Self::Pack => "pack",
            Self::Upload => "upload",
            Self::Receive => "receive",
            Self::Diff => "diff",
            Self::Ssh => "ssh",
            Self::Lfs => "lfs",
            Self::Notes => "notes",
            Self::Submodules => "submodules",
            Self::Workflows => "workflows",
            Self::Tags => "tags",
            Self::Atp => "atp",
            Self::Forge => "forge",
            Self::OutOfScope => "out_of_scope",
            Self::PlannedOther => "planned_other",
        }
    }

    /// Parses a cohort token.
    #[must_use]
    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim() {
            "object" => Some(Self::Object),
            "pack" => Some(Self::Pack),
            "upload" => Some(Self::Upload),
            "receive" => Some(Self::Receive),
            "diff" => Some(Self::Diff),
            "ssh" => Some(Self::Ssh),
            "lfs" => Some(Self::Lfs),
            "notes" => Some(Self::Notes),
            "submodules" => Some(Self::Submodules),
            "workflows" => Some(Self::Workflows),
            "tags" => Some(Self::Tags),
            "atp" => Some(Self::Atp),
            "forge" => Some(Self::Forge),
            "out_of_scope" => Some(Self::OutOfScope),
            "planned_other" => Some(Self::PlannedOther),
            _ => None,
        }
    }
}

impl fmt::Display for CompatCohort {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.tag())
    }
}

/// How a compatibility row binds to executable verdict producers.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum TierABinding {
    /// No executable producer exists yet or surface is out of scope.
    None,
    /// Consumes `tier_a_receipt.json` rows matching this surface.
    TierA,
    /// Consumes `e2e.ndjson` logs from `producer_suites`.
    E2eNdjson,
    /// Consumes both `tier_a_receipt.json` and `e2e.ndjson`.
    Both,
}

impl TierABinding {
    /// Stable binding token.
    #[must_use]
    pub const fn tag(self) -> &'static str {
        match self {
            Self::None => "none",
            Self::TierA => "tier_a",
            Self::E2eNdjson => "e2e_ndjson",
            Self::Both => "both",
        }
    }

    /// Parses a binding token.
    #[must_use]
    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim() {
            "none" => Some(Self::None),
            "tier_a" => Some(Self::TierA),
            "e2e_ndjson" => Some(Self::E2eNdjson),
            "both" => Some(Self::Both),
            _ => None,
        }
    }
}

/// Closed deterministic compatibility-status lattice.
///
/// Ordering reflects admissibility strength from weakest (`Missing`) to
/// strongest (`Present`) so optimistic hand-edits can be detected algebraically.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum CompatStatus {
    /// Required corpus absent, zero-run, stale, wrong profile/toolchain, or failed.
    Missing = 0,
    /// Explicitly out-of-scope or planned/experimental surface without support.
    Unsupported = 1,
    /// Subset of required producers passed while others are missing, failed, or stale.
    Partial = 2,
    /// All required producers passed on the exact target revision/profile with
    /// only registered accepted divergences.
    AcceptedDivergence = 3,
    /// All required producers passed on the exact target revision/profile with
    /// zero failures, zero skips, and zero unregistered divergences.
    Present = 4,
}

impl CompatStatus {
    /// Stable lowercase token.
    #[must_use]
    pub const fn tag(self) -> &'static str {
        match self {
            Self::Missing => "missing",
            Self::Unsupported => "unsupported",
            Self::Partial => "partial",
            Self::AcceptedDivergence => "accepted_divergence",
            Self::Present => "present",
        }
    }

    /// Whether this status satisfies a release profile claim for a row.
    #[must_use]
    pub const fn is_admissible_for_claim(self) -> bool {
        matches!(self, Self::Present | Self::AcceptedDivergence)
    }

    /// Parses a compatibility status token.
    #[must_use]
    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim() {
            "missing" => Some(Self::Missing),
            "unsupported" => Some(Self::Unsupported),
            "partial" => Some(Self::Partial),
            "accepted_divergence" => Some(Self::AcceptedDivergence),
            "present" => Some(Self::Present),
            _ => None,
        }
    }
}

impl fmt::Display for CompatStatus {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.tag())
    }
}

/// Outcome of one executable producer run for a compatibility row.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum VerdictKind {
    /// Producer executed >= 1 assertions and all passed cleanly.
    Pass,
    /// Producer passed with explicit registered divergences.
    PassWithAcceptedDivergence,
    /// One or more assertions failed or producer exited nonzero.
    Fail,
    /// Producer skipped required assertions.
    Skipped,
    /// Producer reported an explicit unsupported/unavailable oracle result.
    Unsupported,
    /// Producer executed zero assertions (`zero_assertions == true` or `total == 0`).
    ZeroRun,
}

impl VerdictKind {
    /// Stable token.
    #[must_use]
    pub const fn tag(self) -> &'static str {
        match self {
            Self::Pass => "pass",
            Self::PassWithAcceptedDivergence => "pass_with_accepted_divergence",
            Self::Fail => "fail",
            Self::Skipped => "skipped",
            Self::Unsupported => "unsupported",
            Self::ZeroRun => "zero_run",
        }
    }

    /// Parses a verdict kind token.
    #[must_use]
    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim() {
            "pass" => Some(Self::Pass),
            "pass_with_accepted_divergence" => Some(Self::PassWithAcceptedDivergence),
            "fail" => Some(Self::Fail),
            "skipped" => Some(Self::Skipped),
            "unsupported" => Some(Self::Unsupported),
            "zero_run" => Some(Self::ZeroRun),
            _ => None,
        }
    }
}

/// Claim transition computed between an optional prior snapshot and the current
/// executable ledger.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ClaimTransition {
    /// Status strictly strengthened based on passing executable verdicts.
    Promoted,
    /// Status remained unchanged on the current target revision/profile.
    Maintained,
    /// Status strictly weakened (or stayed non-admissible after regression/staleness).
    Demoted,
    /// Row is not claimed by the selected release profile.
    NotClaimed,
}

impl ClaimTransition {
    /// Stable lowercase token.
    #[must_use]
    pub const fn tag(self) -> &'static str {
        match self {
            Self::Promoted => "promoted",
            Self::Maintained => "maintained",
            Self::Demoted => "demoted",
            Self::NotClaimed => "not_claimed",
        }
    }
}

/// Specific reason a row was not promoted or was demoted.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum DemotionReason {
    /// No executable producer suite is bound to this required row yet.
    NoProducerBound,
    /// A required producer supplied no verdict artifact.
    MissingRequiredProducer { producer_id: String },
    /// Producer executed zero assertions (`zero-run` is never a pass).
    ZeroRunVerdict { producer_id: String },
    /// Producer reported failing assertions.
    ProducerFailed { producer_id: String, failed: u64 },
    /// Producer skipped assertions.
    ProducerSkipped { producer_id: String, skipped: u64 },
    /// Producer reported an unsupported / unavailable oracle result.
    ProducerUnsupported { producer_id: String },
    /// Verdict was captured at a different source revision than the target.
    StaleRevision {
        producer_id: String,
        expected: String,
        observed: String,
    },
    /// Verdict was captured with a different Rust toolchain than the target.
    ToolchainMismatch {
        producer_id: String,
        expected: String,
        observed: String,
    },
    /// Verdict was captured for a different release profile than the target.
    ProfileMismatch {
        producer_id: String,
        expected: ReleaseProfile,
        observed: String,
    },
    /// Verdict carried a divergence not registered in `accepted_divergences`.
    UnregisteredDivergence {
        producer_id: String,
        divergence: String,
    },
    /// Artifact digest was empty or malformed (must be 64 lowercase hex chars).
    InvalidArtifactDigest { producer_id: String },
    /// Only a proper subset of required producers passed cleanly.
    PartialCoverage { passed: usize, required: usize },
}

impl fmt::Display for DemotionReason {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NoProducerBound => formatter.write_str("no executable producer bound"),
            Self::MissingRequiredProducer { producer_id } => {
                write!(
                    formatter,
                    "missing required producer verdict `{producer_id}`"
                )
            }
            Self::ZeroRunVerdict { producer_id } => {
                write!(formatter, "zero-run verdict from `{producer_id}`")
            }
            Self::ProducerFailed {
                producer_id,
                failed,
            } => write!(
                formatter,
                "producer `{producer_id}` failed ({failed} failing assertions)"
            ),
            Self::ProducerSkipped {
                producer_id,
                skipped,
            } => write!(
                formatter,
                "producer `{producer_id}` skipped {skipped} assertions"
            ),
            Self::ProducerUnsupported { producer_id } => {
                write!(formatter, "producer `{producer_id}` reported unsupported")
            }
            Self::StaleRevision {
                producer_id,
                expected,
                observed,
            } => write!(
                formatter,
                "stale revision from `{producer_id}`: expected `{expected}`, observed `{observed}`"
            ),
            Self::ToolchainMismatch {
                producer_id,
                expected,
                observed,
            } => write!(
                formatter,
                "toolchain mismatch from `{producer_id}`: expected `{expected}`, observed `{observed}`"
            ),
            Self::ProfileMismatch {
                producer_id,
                expected,
                observed,
            } => write!(
                formatter,
                "profile mismatch from `{producer_id}`: expected `{expected}`, observed `{observed}`"
            ),
            Self::UnregisteredDivergence {
                producer_id,
                divergence,
            } => write!(
                formatter,
                "unregistered divergence `{divergence}` from `{producer_id}`"
            ),
            Self::InvalidArtifactDigest { producer_id } => {
                write!(formatter, "invalid artifact sha256 from `{producer_id}`")
            }
            Self::PartialCoverage { passed, required } => {
                write!(
                    formatter,
                    "partial corpus coverage: {passed} of {required} producers passed"
                )
            }
        }
    }
}

/// One parsed target row directly from `docs/GIT_COMPATIBILITY_MATRIX.md`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MatrixRowSpec {
    /// Section table in `docs/GIT_COMPATIBILITY_MATRIX.md`.
    pub section: MatrixSection,
    /// Exact verbatim surface name from column 1.
    pub surface: String,
    /// Exact verbatim target status from column 2.
    pub target_status_raw: String,
    /// Parsed closed base target status.
    pub target_base: TargetStatusBase,
    /// Optional narrowing qualifier after base target status.
    pub target_qualifier: Option<String>,
}

/// One validated target-and-producer row from `registries/compatibility_ledger.tsv`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TargetLedgerRow {
    /// Stable identifier (`GCM-001`..`GCM-057`).
    pub id: String,
    /// Matrix section.
    pub section: MatrixSection,
    /// Exact surface name matching `docs/GIT_COMPATIBILITY_MATRIX.md`.
    pub surface: String,
    /// Exact verbatim target status string.
    pub target_status_raw: String,
    /// Parsed closed base target status.
    pub target_base: TargetStatusBase,
    /// Optional narrowing qualifier.
    pub target_qualifier: Option<String>,
    /// Compatibility cohort.
    pub cohort: CompatCohort,
    /// Release profiles that claim this row (empty when `none`).
    pub claimed_by_profiles: BTreeSet<ReleaseProfile>,
    /// Bound executable producer suite paths (empty when `none`).
    pub producer_suites: Vec<String>,
    /// Tier A / NDJSON binding mode.
    pub tier_a_binding: TierABinding,
    /// Registered accepted divergence identifiers.
    pub accepted_divergences: BTreeSet<String>,
    /// Owning bead identifier.
    pub owning_bead: String,
    /// Registry lifecycle status (`active`).
    pub registry_status: String,
}

impl TargetLedgerRow {
    /// Whether `profile` claims this row as a release requirement.
    #[must_use]
    pub fn is_claimed_by(&self, profile: ReleaseProfile) -> bool {
        self.claimed_by_profiles.contains(&profile)
    }
}

/// Complete, validated target matrix with exact 1-to-1 parity between
/// `docs/GIT_COMPATIBILITY_MATRIX.md` and `registries/compatibility_ledger.tsv`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TargetMatrix {
    rows: BTreeMap<String, TargetLedgerRow>,
    target_digest: Digest,
}

impl TargetMatrix {
    /// Parses all three target tables from `docs/GIT_COMPATIBILITY_MATRIX.md`.
    ///
    /// # Errors
    ///
    /// Returns [`CompatLedgerRefusal`] if any section is missing, contains a
    /// duplicate surface within a section, or declares an unknown base target status.
    pub fn parse_markdown_matrix(md: &str) -> Result<Vec<MatrixRowSpec>, CompatLedgerRefusal> {
        let mut current_section: Option<MatrixSection> = None;
        let mut in_table = false;
        let mut seen = BTreeSet::new();
        let mut rows = Vec::new();

        for (index, line) in md.lines().enumerate() {
            let line_no = index + 1;
            let trimmed = line.trim();
            if let Some(heading) = trimmed.strip_prefix("## ") {
                current_section = MatrixSection::from_heading(heading);
                in_table = false;
                continue;
            }
            let Some(section) = current_section else {
                continue;
            };
            if trimmed.starts_with("| Surface |") {
                in_table = true;
                continue;
            }
            if !in_table {
                continue;
            }
            if !trimmed.starts_with('|') {
                in_table = false;
                continue;
            }
            let cols: Vec<&str> = trimmed
                .trim_matches('|')
                .split('|')
                .map(str::trim)
                .collect();
            if cols.len() != 3 || cols[0].is_empty() || cols[0].starts_with("---") {
                continue;
            }
            let surface = cols[0].to_owned();
            let target_status_raw = cols[1].to_owned();
            let Some((target_base, target_qualifier)) =
                TargetStatusBase::parse_prefix(&target_status_raw)
            else {
                return Err(CompatLedgerRefusal::UnknownTargetStatus {
                    line: line_no,
                    value: target_status_raw,
                });
            };
            if !seen.insert((section, surface.clone())) {
                return Err(CompatLedgerRefusal::DuplicateMatrixSurface { section, surface });
            }
            rows.push(MatrixRowSpec {
                section,
                surface,
                target_status_raw,
                target_base,
                target_qualifier,
            });
        }

        if rows.is_empty() {
            return Err(CompatLedgerRefusal::EmptyMatrix);
        }
        Ok(rows)
    }

    /// Parses `registries/compatibility_ledger.tsv` and verifies exact 1-to-1
    /// row-set equality against `docs/GIT_COMPATIBILITY_MATRIX.md`.
    ///
    /// # Errors
    ///
    /// Refuses malformed headers, duplicate/unsorted IDs, unknown tags, missing
    /// matrix rows, orphan ledger rows, or drifted target statuses.
    pub fn parse_tsv_and_verify_matrix(
        tsv: &str,
        matrix_md: &str,
    ) -> Result<Self, CompatLedgerRefusal> {
        let matrix_rows = Self::parse_markdown_matrix(matrix_md)?;
        let mut matrix_by_key: BTreeMap<(MatrixSection, String), MatrixRowSpec> = BTreeMap::new();
        for spec in matrix_rows {
            matrix_by_key.insert((spec.section, spec.surface.clone()), spec);
        }

        let mut lines = tsv
            .lines()
            .enumerate()
            .filter(|(_, line)| !line.trim().is_empty());

        let Some((_, marker)) = lines.next() else {
            return Err(CompatLedgerRefusal::InvalidMarker {
                observed: String::new(),
            });
        };
        if marker.trim() != COMPAT_LEDGER_MARKER {
            return Err(CompatLedgerRefusal::InvalidMarker {
                observed: marker.trim().to_owned(),
            });
        }

        let Some((_, header)) = lines.find(|(_, line)| !line.trim_start().starts_with('#')) else {
            return Err(CompatLedgerRefusal::InvalidHeader {
                observed: Vec::new(),
            });
        };
        let header_cols: Vec<&str> = header.split('\t').collect();
        if header_cols.as_slice() != COMPAT_LEDGER_HEADER {
            return Err(CompatLedgerRefusal::InvalidHeader {
                observed: header_cols.into_iter().map(str::to_owned).collect(),
            });
        }

        let mut rows = BTreeMap::new();
        let mut matched_keys = BTreeSet::new();
        let mut previous_id: Option<String> = None;

        for (index, line) in lines {
            let line_no = index + 1;
            if line.trim_start().starts_with('#') {
                continue;
            }
            let cols: Vec<&str> = line.split('\t').collect();
            if cols.len() != COMPAT_LEDGER_HEADER.len() {
                return Err(CompatLedgerRefusal::ColumnCountMismatch {
                    line: line_no,
                    observed: cols.len(),
                });
            }
            for (col_idx, value) in cols.iter().enumerate() {
                if value.trim().is_empty() {
                    return Err(CompatLedgerRefusal::EmptyField {
                        line: line_no,
                        field: COMPAT_LEDGER_HEADER[col_idx],
                    });
                }
            }

            let id = cols[0].trim().to_owned();
            if !is_valid_gcm_id(&id) {
                return Err(CompatLedgerRefusal::InvalidRowId { line: line_no, id });
            }
            if rows.contains_key(&id) {
                return Err(CompatLedgerRefusal::DuplicateRowId { line: line_no, id });
            }
            if let Some(prev) = &previous_id
                && id < *prev
            {
                return Err(CompatLedgerRefusal::UnsortedRowId {
                    line: line_no,
                    id,
                    previous: prev.clone(),
                });
            }
            previous_id = Some(id.clone());

            let section =
                MatrixSection::parse(cols[1]).ok_or_else(|| CompatLedgerRefusal::UnknownTag {
                    line: line_no,
                    field: "section",
                    value: cols[1].trim().to_owned(),
                })?;
            let surface = cols[2].trim().to_owned();
            let target_status_raw = cols[3].trim().to_owned();
            let Some((target_base, target_qualifier)) =
                TargetStatusBase::parse_prefix(&target_status_raw)
            else {
                return Err(CompatLedgerRefusal::UnknownTargetStatus {
                    line: line_no,
                    value: target_status_raw,
                });
            };
            let cohort =
                CompatCohort::parse(cols[4]).ok_or_else(|| CompatLedgerRefusal::UnknownTag {
                    line: line_no,
                    field: "cohort",
                    value: cols[4].trim().to_owned(),
                })?;

            let mut claimed_by_profiles = BTreeSet::new();
            let profiles_raw = cols[5].trim();
            if profiles_raw != "none" {
                for token in profiles_raw.split(',') {
                    let Some(profile) = ReleaseProfile::parse(token) else {
                        return Err(CompatLedgerRefusal::UnknownTag {
                            line: line_no,
                            field: "release_profiles",
                            value: token.trim().to_owned(),
                        });
                    };
                    claimed_by_profiles.insert(profile);
                }
            }
            if target_base.is_planned_or_unsupported() && !claimed_by_profiles.is_empty() {
                return Err(CompatLedgerRefusal::NonV1SurfaceClaimedInTarget {
                    line: line_no,
                    id,
                    target_status: target_status_raw,
                });
            }

            let producer_suites = parse_semicolon_list(cols[6]);
            let tier_a_binding =
                TierABinding::parse(cols[7]).ok_or_else(|| CompatLedgerRefusal::UnknownTag {
                    line: line_no,
                    field: "tier_a_binding",
                    value: cols[7].trim().to_owned(),
                })?;
            let accepted_divergences: BTreeSet<String> =
                parse_semicolon_list(cols[8]).into_iter().collect();

            let key = (section, surface.clone());
            let Some(matrix_spec) = matrix_by_key.get(&key) else {
                return Err(CompatLedgerRefusal::OrphanLedgerRow {
                    id,
                    section,
                    surface,
                });
            };
            if !matched_keys.insert(key) {
                return Err(CompatLedgerRefusal::DuplicateMatrixSurface { section, surface });
            }
            if matrix_spec.target_status_raw != target_status_raw {
                return Err(CompatLedgerRefusal::TargetStatusMismatch {
                    id,
                    expected: matrix_spec.target_status_raw.clone(),
                    observed: target_status_raw,
                });
            }

            rows.insert(
                id.clone(),
                TargetLedgerRow {
                    id,
                    section,
                    surface,
                    target_status_raw,
                    target_base,
                    target_qualifier,
                    cohort,
                    claimed_by_profiles,
                    producer_suites,
                    tier_a_binding,
                    accepted_divergences,
                    owning_bead: cols[9].trim().to_owned(),
                    registry_status: cols[10].trim().to_owned(),
                },
            );
        }

        let missing: Vec<(MatrixSection, String)> = matrix_by_key
            .keys()
            .filter(|key| !matched_keys.contains(*key))
            .cloned()
            .collect();
        if !missing.is_empty() {
            return Err(CompatLedgerRefusal::MissingTargetRows { missing });
        }

        let target_digest = compute_target_digest(&rows);
        Ok(Self {
            rows,
            target_digest,
        })
    }

    /// Number of target rows in the matrix.
    #[must_use]
    pub fn len(&self) -> usize {
        self.rows.len()
    }

    /// True if the target matrix has zero rows.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.rows.is_empty()
    }

    /// Returns a row by its stable `GCM-NNN` identifier.
    #[must_use]
    pub fn get(&self, id: &str) -> Option<&TargetLedgerRow> {
        self.rows.get(id)
    }

    /// Iterates over all validated rows in canonical `GCM-NNN` order.
    pub fn rows(&self) -> impl Iterator<Item = &TargetLedgerRow> {
        self.rows.values()
    }

    /// Canonical SHA-256 digest committing to the exact target row set.
    #[must_use]
    pub const fn target_digest(&self) -> &Digest {
        &self.target_digest
    }
}

/// One executable verdict artifact emitted by a compatibility producer.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProducerVerdict {
    /// Target compatibility row ID (`GCM-NNN`).
    pub row_id: String,
    /// Producer suite path (matching `producer_suites` in the target matrix).
    pub producer_id: String,
    /// Verdict outcome kind.
    pub verdict_kind: VerdictKind,
    /// Exact source revision SHA at which the producer ran.
    pub revision: String,
    /// Exact Rust toolchain used by the producer run.
    pub toolchain: String,
    /// Release profile token declared by the producer run.
    pub profile: String,
    /// Pinned oracle version/identity (e.g. `git-2.54.0` or `native`).
    pub oracle_pin: String,
    /// Client/tool version observed (e.g. `git-2.54.0`).
    pub client_version: String,
    /// Repository-relative or absolute path to the verdict artifact.
    pub artifact_path: String,
    /// 64-character lowercase hex SHA-256 digest of the verdict artifact bytes.
    pub artifact_sha256: String,
    /// Total discovered assertions executed by the producer.
    pub assertions_total: u64,
    /// Assertions that passed.
    pub assertions_passed: u64,
    /// Assertions that failed.
    pub assertions_failed: u64,
    /// Assertions that were skipped.
    pub assertions_skipped: u64,
    /// Assertions marked unsupported.
    pub assertions_unsupported: u64,
    /// Registered or observed divergence identifiers emitted by this producer.
    pub observed_divergences: BTreeSet<String>,
    /// Advisory bead-closure flag: intentionally NEVER promotes compatibility status.
    pub bead_closed_hint: bool,
}

/// Execution context against which all producer verdicts are staleness-gated.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GenerationContext {
    /// Expected exact commit SHA of the candidate under evaluation.
    pub expected_revision: String,
    /// Expected Rust toolchain pin (from `rust-toolchain.toml`).
    pub expected_toolchain: String,
    /// Release profile being evaluated (`single-node` or `v1-full`).
    pub selected_profile: ReleaseProfile,
    /// 64-hex SHA-256 of `docs/GIT_COMPATIBILITY_MATRIX.md`.
    pub matrix_sha256: String,
    /// Default oracle pin label when a row has no verdicts.
    pub default_oracle_pin: String,
    /// Default client version label when a row has no verdicts.
    pub default_client_version: String,
}

/// Prior or checked-in row status used for transition detection and
/// hand-edited optimistic-status refusal.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PriorRowSnapshot {
    /// Stable `GCM-NNN` row ID.
    pub id: String,
    /// Previously recorded or hand-claimed status.
    pub status: CompatStatus,
    /// Revision claimed by that snapshot.
    pub revision: String,
    /// Release profile claimed by that snapshot.
    pub profile: ReleaseProfile,
}

/// Artifact digest commitment retained on one generated ledger row.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct VerdictArtifactRef {
    /// Producer suite identifier.
    pub producer_id: String,
    /// Artifact file path.
    pub artifact_path: String,
    /// 64-hex lowercase SHA-256 digest.
    pub artifact_sha256: String,
}

/// Generated compatibility verdict for one exact target row.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LedgerRowResult {
    /// Stable `GCM-NNN` identifier.
    pub id: String,
    /// Matrix section.
    pub section: MatrixSection,
    /// Exact verbatim surface name.
    pub surface: String,
    /// Exact target status from `docs/GIT_COMPATIBILITY_MATRIX.md`.
    pub target_status_raw: String,
    /// Parsed target status base.
    pub target_base: TargetStatusBase,
    /// Cohort classification.
    pub cohort: CompatCohort,
    /// Current computed status in the closed lattice.
    pub status: CompatStatus,
    /// Optional prior status from previous ledger snapshot.
    pub prior_status: Option<CompatStatus>,
    /// Deterministic claim transition.
    pub claim_transition: ClaimTransition,
    /// Whether the selected release profile claims this row.
    pub claimed_by_selected_profile: bool,
    /// True iff `claimed_by_selected_profile && !status.is_admissible_for_claim()`.
    pub blocking_release: bool,
    /// Exact oracle pin(s) observed across admitted verdicts (or `none`).
    pub oracle_pin: String,
    /// Exact client version(s) observed across admitted verdicts (or `none`).
    pub client_version: String,
    /// Toolchain pin bound to this evaluation.
    pub toolchain: String,
    /// Release profile bound to this evaluation.
    pub profile: ReleaseProfile,
    /// Revision at which all required producers were verified (or `unverified`).
    pub last_verified_revision: String,
    /// Canonical sorted artifact commitments consumed for this row.
    pub verdict_artifacts: Vec<VerdictArtifactRef>,
    /// Explicit demotion/refusal reasons when status is not `Present`.
    pub demotion_reasons: Vec<DemotionReason>,
    /// Explicit applicability scope carried into FG-055 claim output.
    pub applicability: String,
    /// Explicit non-claims carried into FG-055 claim output.
    pub non_claims: String,
}

/// Complete generated compatibility ledger for a single revision and profile.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CompatibilityLedger {
    context: GenerationContext,
    target_digest: Digest,
    generated_digest: Digest,
    rows: BTreeMap<String, LedgerRowResult>,
}

/// Release claim bundle routed through `fgit-claim` and `fgit-evidence` (`FG-055`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReleaseClaimBundle {
    /// Selected release profile.
    pub profile: ReleaseProfile,
    /// Verified revision SHA.
    pub revision: String,
    /// Verified toolchain pin.
    pub toolchain: String,
    /// Canonical target row-set digest.
    pub target_digest: Digest,
    /// Canonical generated ledger digest.
    pub generated_digest: Digest,
    /// Immutable FG-055 evidence records, one per claimed row in canonical order.
    pub claim_records: Vec<EvidenceRecord>,
    /// Non-claimed planned/experimental/out-of-scope rows kept visible as non-claims.
    pub non_claimed_visible_rows: Vec<String>,
}

/// Typed refusal emitted by target parsing, ledger generation, projection
/// staleness checks, or FG-055 release-claim gating.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CompatLedgerRefusal {
    /// Markdown matrix contained zero valid rows.
    EmptyMatrix,
    /// Markdown matrix contained an unknown target-status base token.
    UnknownTargetStatus { line: usize, value: String },
    /// Duplicate `(section, surface)` entry.
    DuplicateMatrixSurface {
        section: MatrixSection,
        surface: String,
    },
    /// Registry missing `# franken-registry-v1` marker.
    InvalidMarker { observed: String },
    /// Registry header mismatch.
    InvalidHeader { observed: Vec<String> },
    /// Wrong column count on a registry line.
    ColumnCountMismatch { line: usize, observed: usize },
    /// Empty required field.
    EmptyField { line: usize, field: &'static str },
    /// Malformed `GCM-NNN` identifier.
    InvalidRowId { line: usize, id: String },
    /// Duplicate `GCM-NNN` identifier.
    DuplicateRowId { line: usize, id: String },
    /// Unsorted `GCM-NNN` identifier.
    UnsortedRowId {
        line: usize,
        id: String,
        previous: String,
    },
    /// Unknown closed enum tag in TSV.
    UnknownTag {
        line: usize,
        field: &'static str,
        value: String,
    },
    /// Planned, experimental, or out-of-scope row claimed in target profile column.
    NonV1SurfaceClaimedInTarget {
        line: usize,
        id: String,
        target_status: String,
    },
    /// Ledger row has no matching `(section, surface)` in `docs/GIT_COMPATIBILITY_MATRIX.md`.
    OrphanLedgerRow {
        id: String,
        section: MatrixSection,
        surface: String,
    },
    /// Target status in ledger disagrees with `docs/GIT_COMPATIBILITY_MATRIX.md`.
    TargetStatusMismatch {
        id: String,
        expected: String,
        observed: String,
    },
    /// One or more `docs/GIT_COMPATIBILITY_MATRIX.md` rows are missing from the ledger.
    MissingTargetRows {
        missing: Vec<(MatrixSection, String)>,
    },
    /// A supplied verdict referenced a row ID outside the target matrix.
    OrphanVerdictRow { row_id: String, producer_id: String },
    /// Checked-in projection had duplicate, missing, or orphan row IDs.
    ProjectionRowSetMismatch { detail: String },
    /// Checked-in projection was hand-edited to claim a stronger status than
    /// executable evidence supports (or stale revision/profile).
    HandEditedOptimisticStatus {
        row_id: String,
        claimed: CompatStatus,
        computed: CompatStatus,
        reason: String,
    },
    /// Planned, experimental, or out-of-scope row was improperly promoted without
    /// admissible executable evidence or into a release claim.
    PlannedRowIncorrectlyPromoted {
        row_id: String,
        target_status: String,
        claimed: CompatStatus,
    },
    /// One or more claimed rows failed admissibility and blocked release-claim emission.
    ReleaseGateBlocked {
        profile: ReleaseProfile,
        blocking_rows: Vec<(String, CompatStatus, Vec<DemotionReason>)>,
    },
    /// Underlying FG-055 `fgit-evidence` or `fgit-claim` validation refused a claim record.
    Evidence(Box<EvidenceRefusal>),
}

impl fmt::Display for CompatLedgerRefusal {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::EmptyMatrix => {
                formatter.write_str("compatibility matrix parsed zero target rows")
            }
            Self::UnknownTargetStatus { line, value } => {
                write!(formatter, "unknown target_status `{value}` at line {line}")
            }
            Self::DuplicateMatrixSurface { section, surface } => {
                write!(formatter, "duplicate surface `{surface}` in `{section}`")
            }
            Self::InvalidMarker { observed } => write!(
                formatter,
                "invalid compatibility_ledger marker `{observed}`; expected `{COMPAT_LEDGER_MARKER}`"
            ),
            Self::InvalidHeader { observed } => {
                write!(
                    formatter,
                    "invalid compatibility_ledger header: {observed:?}"
                )
            }
            Self::ColumnCountMismatch { line, observed } => write!(
                formatter,
                "compatibility_ledger line {line} expected {} columns, observed {observed}",
                COMPAT_LEDGER_HEADER.len()
            ),
            Self::EmptyField { line, field } => {
                write!(formatter, "empty field `{field}` at line {line}")
            }
            Self::InvalidRowId { line, id } => {
                write!(formatter, "invalid GCM row id `{id}` at line {line}")
            }
            Self::DuplicateRowId { line, id } => {
                write!(formatter, "duplicate row id `{id}` at line {line}")
            }
            Self::UnsortedRowId { line, id, previous } => write!(
                formatter,
                "row id `{id}` at line {line} is out of order after `{previous}`"
            ),
            Self::UnknownTag { line, field, value } => {
                write!(formatter, "unknown `{field}` tag `{value}` at line {line}")
            }
            Self::NonV1SurfaceClaimedInTarget {
                line,
                id,
                target_status,
            } => write!(
                formatter,
                "row {id} at line {line} has non-v1 target `{target_status}` but claims release profiles"
            ),
            Self::OrphanLedgerRow {
                id,
                section,
                surface,
            } => write!(
                formatter,
                "orphan ledger row {id} (`{section}` / `{surface}`) not found in matrix"
            ),
            Self::TargetStatusMismatch {
                id,
                expected,
                observed,
            } => write!(
                formatter,
                "row {id} target_status `{observed}` mismatches matrix `{expected}`"
            ),
            Self::MissingTargetRows { missing } => {
                write!(formatter, "ledger missing {} target row(s)", missing.len())
            }
            Self::OrphanVerdictRow {
                row_id,
                producer_id,
            } => write!(
                formatter,
                "verdict from `{producer_id}` references unknown row `{row_id}`"
            ),
            Self::ProjectionRowSetMismatch { detail } => {
                write!(
                    formatter,
                    "checked-in projection row-set mismatch: {detail}"
                )
            }
            Self::HandEditedOptimisticStatus {
                row_id,
                claimed,
                computed,
                reason,
            } => write!(
                formatter,
                "hand-edited optimistic status on {row_id}: claimed `{claimed}`, computed `{computed}` ({reason})"
            ),
            Self::PlannedRowIncorrectlyPromoted {
                row_id,
                target_status,
                claimed,
            } => write!(
                formatter,
                "planned/non-v1 row {row_id} (`{target_status}`) incorrectly promoted to `{claimed}`"
            ),
            Self::ReleaseGateBlocked {
                profile,
                blocking_rows,
            } => write!(
                formatter,
                "release compatibility gate for `{profile}` blocked by {} row(s)",
                blocking_rows.len()
            ),
            Self::Evidence(error) => fmt::Display::fmt(error, formatter),
        }
    }
}

impl std::error::Error for CompatLedgerRefusal {}

impl From<EvidenceRefusal> for CompatLedgerRefusal {
    fn from(error: EvidenceRefusal) -> Self {
        Self::Evidence(Box::new(error))
    }
}

impl CompatibilityLedger {
    /// Deterministically generates the complete compatibility ledger from
    /// validated target rows and executable producer verdicts.
    ///
    /// Input verdict order does not affect output bytes or digests.
    ///
    /// # Errors
    ///
    /// Refuses verdicts targeting unknown/orphan row IDs or prior snapshots
    /// with duplicate or unknown row IDs.
    pub fn generate(
        target: &TargetMatrix,
        context: &GenerationContext,
        verdicts: &[ProducerVerdict],
        prior: Option<&[PriorRowSnapshot]>,
    ) -> Result<Self, CompatLedgerRefusal> {
        let mut by_row: BTreeMap<&str, BTreeMap<&str, &ProducerVerdict>> = BTreeMap::new();
        for verdict in verdicts {
            if target.get(&verdict.row_id).is_none() {
                return Err(CompatLedgerRefusal::OrphanVerdictRow {
                    row_id: verdict.row_id.clone(),
                    producer_id: verdict.producer_id.clone(),
                });
            }
            by_row
                .entry(verdict.row_id.as_str())
                .or_default()
                .insert(verdict.producer_id.as_str(), verdict);
        }

        let mut prior_map: BTreeMap<&str, &PriorRowSnapshot> = BTreeMap::new();
        if let Some(snapshots) = prior {
            for snap in snapshots {
                if target.get(&snap.id).is_none() {
                    return Err(CompatLedgerRefusal::ProjectionRowSetMismatch {
                        detail: format!("prior snapshot contains orphan row `{}`", snap.id),
                    });
                }
                if prior_map.insert(snap.id.as_str(), snap).is_some() {
                    return Err(CompatLedgerRefusal::ProjectionRowSetMismatch {
                        detail: format!("prior snapshot contains duplicate row `{}`", snap.id),
                    });
                }
            }
        }

        let mut rows = BTreeMap::new();
        for spec in target.rows() {
            let row_verdicts = by_row.get(spec.id.as_str());
            let prior_snap = prior_map.get(spec.id.as_str()).copied();
            let result = evaluate_row(spec, context, row_verdicts, prior_snap);
            rows.insert(spec.id.clone(), result);
        }

        let generated_digest = compute_generated_digest(context, &rows);
        Ok(Self {
            context: context.clone(),
            target_digest: target.target_digest().clone(),
            generated_digest,
            rows,
        })
    }

    /// Returns the execution context bound to this generated ledger.
    #[must_use]
    pub const fn context(&self) -> &GenerationContext {
        &self.context
    }

    /// Canonical SHA-256 digest of the target row set.
    #[must_use]
    pub const fn target_digest(&self) -> &Digest {
        &self.target_digest
    }

    /// Canonical SHA-256 digest of the generated ledger rows.
    #[must_use]
    pub const fn generated_digest(&self) -> &Digest {
        &self.generated_digest
    }

    /// Looks up one generated row by stable `GCM-NNN` identifier.
    #[must_use]
    pub fn get(&self, id: &str) -> Option<&LedgerRowResult> {
        self.rows.get(id)
    }

    /// Iterates over every generated row in canonical `GCM-NNN` order.
    pub fn rows(&self) -> impl Iterator<Item = &LedgerRowResult> {
        self.rows.values()
    }

    /// Verifies a checked-in or hand-edited compatibility projection against
    /// this freshly generated ledger, refusing missing/duplicate/orphan rows,
    /// stale revisions, wrong profiles, improperly promoted planned rows, and
    /// optimistic hand edits.
    ///
    /// # Errors
    ///
    /// Returns a typed [`CompatLedgerRefusal`] naming the first violation.
    pub fn verify_checked_in_projection(
        &self,
        claimed_rows: &[PriorRowSnapshot],
    ) -> Result<(), CompatLedgerRefusal> {
        let mut seen = BTreeSet::new();
        for snap in claimed_rows {
            if !seen.insert(snap.id.as_str()) {
                return Err(CompatLedgerRefusal::ProjectionRowSetMismatch {
                    detail: format!("duplicate row `{}` in checked-in projection", snap.id),
                });
            }
            let Some(computed) = self.rows.get(&snap.id) else {
                return Err(CompatLedgerRefusal::ProjectionRowSetMismatch {
                    detail: format!("orphan row `{}` in checked-in projection", snap.id),
                });
            };
            if computed.target_base.is_planned_or_unsupported()
                && snap.status.is_admissible_for_claim()
                && !computed.status.is_admissible_for_claim()
            {
                return Err(CompatLedgerRefusal::PlannedRowIncorrectlyPromoted {
                    row_id: snap.id.clone(),
                    target_status: computed.target_status_raw.clone(),
                    claimed: snap.status,
                });
            }
            if snap.status > computed.status {
                return Err(CompatLedgerRefusal::HandEditedOptimisticStatus {
                    row_id: snap.id.clone(),
                    claimed: snap.status,
                    computed: computed.status,
                    reason: "claimed status exceeds executable evidence lattice result".to_owned(),
                });
            }
            if snap.status.is_admissible_for_claim()
                && snap.revision != self.context.expected_revision
            {
                return Err(CompatLedgerRefusal::HandEditedOptimisticStatus {
                    row_id: snap.id.clone(),
                    claimed: snap.status,
                    computed: computed.status,
                    reason: format!(
                        "stale revision `{}` != expected `{}`",
                        snap.revision, self.context.expected_revision
                    ),
                });
            }
            if snap.status.is_admissible_for_claim()
                && snap.profile != self.context.selected_profile
            {
                return Err(CompatLedgerRefusal::HandEditedOptimisticStatus {
                    row_id: snap.id.clone(),
                    claimed: snap.status,
                    computed: computed.status,
                    reason: format!(
                        "profile mismatch `{}` != expected `{}`",
                        snap.profile, self.context.selected_profile
                    ),
                });
            }
        }
        if seen.len() != self.rows.len() {
            let missing: Vec<&str> = self
                .rows
                .keys()
                .map(String::as_str)
                .filter(|id| !seen.contains(id))
                .collect();
            return Err(CompatLedgerRefusal::ProjectionRowSetMismatch {
                detail: format!("missing {} row(s), first: {}", missing.len(), missing[0]),
            });
        }
        Ok(())
    }

    /// Routes all claimed compatibility rows through FG-055 (`fgit-claim` and
    /// [`EvidenceRecord`]), refusing release publication if ANY row claimed by
    /// `self.context.selected_profile` fails admissibility.
    ///
    /// Planned, experimental, and explicitly out-of-scope rows that are NOT
    /// claimed by the selected profile are recorded in
    /// [`ReleaseClaimBundle::non_claimed_visible_rows`] and do not block release.
    ///
    /// # Errors
    ///
    /// Returns [`CompatLedgerRefusal::ReleaseGateBlocked`] if any claimed row is
    /// `Missing`, `Partial`, or `Unsupported`, or [`CompatLedgerRefusal::Evidence`]
    /// if canonical evidence framing fails.
    pub fn emit_release_claims(&self) -> Result<ReleaseClaimBundle, CompatLedgerRefusal> {
        let mut blocking_rows = Vec::new();
        let mut claim_records = Vec::new();
        let mut non_claimed_visible_rows = Vec::new();

        for row in self.rows.values() {
            if !row.claimed_by_selected_profile {
                non_claimed_visible_rows.push(format!("{}:{}", row.id, row.status.tag()));
                continue;
            }
            if !row.status.is_admissible_for_claim() {
                blocking_rows.push((row.id.clone(), row.status, row.demotion_reasons.clone()));
                continue;
            }
            // Route through the closed FG-055 claim lattice (`fgit-claim`):
            // BoundedModel differential corpus evidence justifies Benchmark-class
            // compatibility release claims (explicitly never overclaiming Invariant/Proof).
            validate_justification(ClaimRank::Benchmark, ClaimRank::BoundedModel)
                .map_err(EvidenceRefusal::from)?;

            let mut seen_artifacts = BTreeSet::new();
            let mut artifacts = Vec::new();
            for art in &row.verdict_artifacts {
                if !seen_artifacts
                    .insert((art.artifact_path.as_str(), art.artifact_sha256.as_str()))
                {
                    continue;
                }
                let commitment = digest_from_hex_sha256(&art.artifact_sha256)?;
                artifacts.push(EvidenceArtifact::new(
                    EvidenceText::parse("artifact_location", &art.artifact_path)?,
                    commitment,
                ));
            }
            if artifacts.is_empty() {
                blocking_rows.push((
                    row.id.clone(),
                    CompatStatus::Missing,
                    vec![DemotionReason::NoProducerBound],
                ));
                continue;
            }

            let context = EvidenceContext::new(
                vec![
                    EvidenceText::parse(
                        "source_input",
                        &format!("matrix:sha256:{}", self.context.matrix_sha256),
                    )?,
                    EvidenceText::parse(
                        "source_input",
                        &format!("profile:{}", self.context.selected_profile.tag()),
                    )?,
                ],
                EvidenceText::parse(
                    "implementation",
                    &format!("git:{}", self.context.expected_revision),
                )?,
                EvidenceText::parse("toolchain", &self.context.expected_toolchain)?,
                EvidenceText::parse(
                    "selection_strata",
                    &format!("cohort:{}:status:{}", row.cohort.tag(), row.status.tag()),
                )?,
                EvidenceText::parse(
                    "exact_window",
                    &format!("row:{}:oracle:{}", row.id, sanitize_token(&row.oracle_pin)),
                )?,
                EvidenceText::parse("policy_regime", "compat-ledger-v1")?,
                vec![
                    EvidenceText::parse("assumption", &row.applicability)?,
                    EvidenceText::parse("assumption", &row.non_claims)?,
                ],
                EvidenceText::parse("verifier_class", "executable-differential-corpus")?,
                artifacts,
                EvidenceText::parse(
                    "deterministic_fallback",
                    "demote-to-missing-and-block-release",
                )?,
                ReplayCompleteness::Replayable,
                None,
            )?;

            let body = EvidenceRecordBody::new(
                EvidenceText::parse("claim_id", &format!("COMPAT-{}", row.id))?,
                EvidenceText::parse(
                    "claim_scope",
                    &format!("{}:{}", self.context.selected_profile.tag(), row.id),
                )?,
                ClaimRank::Benchmark,
                ClaimRank::BoundedModel,
                context,
            )?;
            let record = EvidenceRecord::new(body)?;
            claim_records.push(record);
        }

        if !blocking_rows.is_empty() {
            return Err(CompatLedgerRefusal::ReleaseGateBlocked {
                profile: self.context.selected_profile,
                blocking_rows,
            });
        }

        Ok(ReleaseClaimBundle {
            profile: self.context.selected_profile,
            revision: self.context.expected_revision.clone(),
            toolchain: self.context.expected_toolchain.clone(),
            target_digest: self.target_digest.clone(),
            generated_digest: self.generated_digest.clone(),
            claim_records,
            non_claimed_visible_rows,
        })
    }

    /// Renders a deterministic canonical TSV representation of the generated
    /// ledger (sorted by `GCM-NNN` ID).
    #[must_use]
    pub fn canonical_tsv(&self) -> String {
        let mut out = String::from(
            "# franken-compat-ledger-v1\n\
             id\tsection\tsurface\ttarget_status\tcohort\tstatus\tclaim_transition\tclaimed\tblocking\toracle_pin\tclient_version\ttoolchain\tprofile\tlast_verified_revision\tartifacts\tdemotion_reasons\n",
        );
        for row in self.rows.values() {
            let artifacts = if row.verdict_artifacts.is_empty() {
                "none".to_owned()
            } else {
                row.verdict_artifacts
                    .iter()
                    .map(|a| format!("{}@sha256:{}", a.artifact_path, a.artifact_sha256))
                    .collect::<Vec<_>>()
                    .join(";")
            };
            let reasons = if row.demotion_reasons.is_empty() {
                "none".to_owned()
            } else {
                row.demotion_reasons
                    .iter()
                    .map(ToString::to_string)
                    .collect::<Vec<_>>()
                    .join("; ")
            };
            let _ = writeln!(
                out,
                "{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}",
                row.id,
                row.section.tag(),
                row.surface,
                row.target_status_raw,
                row.cohort.tag(),
                row.status.tag(),
                row.claim_transition.tag(),
                row.claimed_by_selected_profile,
                row.blocking_release,
                row.oracle_pin,
                row.client_version,
                row.toolchain,
                row.profile.tag(),
                row.last_verified_revision,
                artifacts,
                reasons,
            );
        }
        out
    }
}

fn evaluate_row(
    spec: &TargetLedgerRow,
    context: &GenerationContext,
    row_verdicts: Option<&BTreeMap<&str, &ProducerVerdict>>,
    prior: Option<&PriorRowSnapshot>,
) -> LedgerRowResult {
    let claimed = spec.is_claimed_by(context.selected_profile);
    let mut demotion_reasons = Vec::new();
    let mut artifacts = Vec::new();
    let mut oracles = BTreeSet::new();
    let mut clients = BTreeSet::new();

    let status = if spec.producer_suites.is_empty() {
        if spec.target_base.is_planned_or_unsupported() {
            CompatStatus::Unsupported
        } else {
            demotion_reasons.push(DemotionReason::NoProducerBound);
            CompatStatus::Missing
        }
    } else {
        let mut passed_clean = 0usize;
        let mut passed_with_div = 0usize;
        let mut unsupported_count = 0usize;
        let required_count = spec.producer_suites.len();

        for producer_id in &spec.producer_suites {
            let Some(verdict) = row_verdicts.and_then(|map| map.get(producer_id.as_str()).copied())
            else {
                demotion_reasons.push(DemotionReason::MissingRequiredProducer {
                    producer_id: producer_id.clone(),
                });
                continue;
            };

            if !verdict.oracle_pin.is_empty() {
                oracles.insert(verdict.oracle_pin.clone());
            }
            if !verdict.client_version.is_empty() {
                clients.insert(verdict.client_version.clone());
            }

            let mut producer_ok = true;
            if verdict.revision != context.expected_revision {
                demotion_reasons.push(DemotionReason::StaleRevision {
                    producer_id: producer_id.clone(),
                    expected: context.expected_revision.clone(),
                    observed: verdict.revision.clone(),
                });
                producer_ok = false;
            }
            if verdict.toolchain != context.expected_toolchain {
                demotion_reasons.push(DemotionReason::ToolchainMismatch {
                    producer_id: producer_id.clone(),
                    expected: context.expected_toolchain.clone(),
                    observed: verdict.toolchain.clone(),
                });
                producer_ok = false;
            }
            if verdict.profile != context.selected_profile.tag() {
                demotion_reasons.push(DemotionReason::ProfileMismatch {
                    producer_id: producer_id.clone(),
                    expected: context.selected_profile,
                    observed: verdict.profile.clone(),
                });
                producer_ok = false;
            }
            if !is_hex_sha256(&verdict.artifact_sha256) {
                demotion_reasons.push(DemotionReason::InvalidArtifactDigest {
                    producer_id: producer_id.clone(),
                });
                producer_ok = false;
            } else {
                artifacts.push(VerdictArtifactRef {
                    producer_id: producer_id.clone(),
                    artifact_path: verdict.artifact_path.clone(),
                    artifact_sha256: verdict.artifact_sha256.clone(),
                });
            }

            match verdict.verdict_kind {
                VerdictKind::ZeroRun => {
                    demotion_reasons.push(DemotionReason::ZeroRunVerdict {
                        producer_id: producer_id.clone(),
                    });
                    producer_ok = false;
                }
                VerdictKind::Fail => {
                    demotion_reasons.push(DemotionReason::ProducerFailed {
                        producer_id: producer_id.clone(),
                        failed: verdict.assertions_failed.max(1),
                    });
                    producer_ok = false;
                }
                VerdictKind::Skipped => {
                    demotion_reasons.push(DemotionReason::ProducerSkipped {
                        producer_id: producer_id.clone(),
                        skipped: verdict.assertions_skipped.max(1),
                    });
                    producer_ok = false;
                }
                VerdictKind::Unsupported => {
                    demotion_reasons.push(DemotionReason::ProducerUnsupported {
                        producer_id: producer_id.clone(),
                    });
                    unsupported_count += 1;
                    producer_ok = false;
                }
                VerdictKind::Pass | VerdictKind::PassWithAcceptedDivergence => {
                    if verdict.assertions_total == 0 || verdict.assertions_passed == 0 {
                        demotion_reasons.push(DemotionReason::ZeroRunVerdict {
                            producer_id: producer_id.clone(),
                        });
                        producer_ok = false;
                    }
                    if verdict.assertions_failed > 0 {
                        demotion_reasons.push(DemotionReason::ProducerFailed {
                            producer_id: producer_id.clone(),
                            failed: verdict.assertions_failed,
                        });
                        producer_ok = false;
                    }
                    if verdict.assertions_skipped > 0 {
                        demotion_reasons.push(DemotionReason::ProducerSkipped {
                            producer_id: producer_id.clone(),
                            skipped: verdict.assertions_skipped,
                        });
                        producer_ok = false;
                    }
                    if verdict.assertions_unsupported > 0 {
                        demotion_reasons.push(DemotionReason::ProducerUnsupported {
                            producer_id: producer_id.clone(),
                        });
                        producer_ok = false;
                    }
                }
            }

            let mut had_registered_div = false;
            for div in &verdict.observed_divergences {
                if spec.accepted_divergences.contains(div) {
                    had_registered_div = true;
                } else {
                    demotion_reasons.push(DemotionReason::UnregisteredDivergence {
                        producer_id: producer_id.clone(),
                        divergence: div.clone(),
                    });
                    producer_ok = false;
                }
            }

            if producer_ok {
                if had_registered_div
                    || verdict.verdict_kind == VerdictKind::PassWithAcceptedDivergence
                {
                    passed_with_div += 1;
                } else {
                    passed_clean += 1;
                }
            }
        }

        let passed_total = passed_clean + passed_with_div;
        if passed_total == required_count {
            if passed_with_div > 0 {
                CompatStatus::AcceptedDivergence
            } else {
                CompatStatus::Present
            }
        } else if passed_total > 0 {
            demotion_reasons.push(DemotionReason::PartialCoverage {
                passed: passed_total,
                required: required_count,
            });
            CompatStatus::Partial
        } else if spec.target_base.is_planned_or_unsupported()
            || unsupported_count == required_count
        {
            CompatStatus::Unsupported
        } else {
            CompatStatus::Missing
        }
    };

    artifacts.sort();
    let blocking_release = claimed && !status.is_admissible_for_claim();
    let prior_status = prior.map(|snap| snap.status);
    let claim_transition = if !claimed {
        ClaimTransition::NotClaimed
    } else if let Some(prev) = prior_status {
        if status > prev {
            ClaimTransition::Promoted
        } else if status < prev
            || (prev.is_admissible_for_claim() && !status.is_admissible_for_claim())
        {
            ClaimTransition::Demoted
        } else {
            ClaimTransition::Maintained
        }
    } else if status.is_admissible_for_claim() {
        ClaimTransition::Promoted
    } else {
        ClaimTransition::Demoted
    };

    let oracle_pin = if oracles.is_empty() {
        context.default_oracle_pin.clone()
    } else {
        oracles.into_iter().collect::<Vec<_>>().join(",")
    };
    let client_version = if clients.is_empty() {
        context.default_client_version.clone()
    } else {
        clients.into_iter().collect::<Vec<_>>().join(",")
    };
    let last_verified_revision = if status.is_admissible_for_claim() {
        context.expected_revision.clone()
    } else {
        "unverified".to_owned()
    };

    let applicability = format!(
        "applicability:profile={}:revision={}:toolchain={}",
        context.selected_profile.tag(),
        sanitize_token(&context.expected_revision),
        sanitize_token(&context.expected_toolchain),
    );
    let non_claims = format!(
        "non-claim:bounded-to-admitted-corpus-and-oracle={}:no-unmeasured-client-or-profile-claim",
        sanitize_token(&oracle_pin),
    );

    LedgerRowResult {
        id: spec.id.clone(),
        section: spec.section,
        surface: spec.surface.clone(),
        target_status_raw: spec.target_status_raw.clone(),
        target_base: spec.target_base,
        cohort: spec.cohort,
        status,
        prior_status,
        claim_transition,
        claimed_by_selected_profile: claimed,
        blocking_release,
        oracle_pin,
        client_version,
        toolchain: context.expected_toolchain.clone(),
        profile: context.selected_profile,
        last_verified_revision,
        verdict_artifacts: artifacts,
        demotion_reasons,
        applicability,
        non_claims,
    }
}

fn is_valid_gcm_id(id: &str) -> bool {
    id.strip_prefix("GCM-")
        .is_some_and(|digits| digits.len() == 3 && digits.bytes().all(|b| b.is_ascii_digit()))
}

fn parse_semicolon_list(raw: &str) -> Vec<String> {
    let trimmed = raw.trim();
    if trimmed == "none" || trimmed.is_empty() {
        return Vec::new();
    }
    trimmed
        .split(';')
        .map(str::trim)
        .filter(|item| !item.is_empty())
        .map(str::to_owned)
        .collect()
}

fn is_hex_sha256(hex: &str) -> bool {
    hex.len() == 64
        && hex
            .bytes()
            .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'))
}

fn digest_from_hex_sha256(hex: &str) -> Result<Digest, EvidenceRefusal> {
    if !is_hex_sha256(hex) {
        return Err(EvidenceRefusal::InvalidText {
            field: "artifact_sha256",
            reason: "must be 64 lowercase hex characters",
        });
    }
    let mut bytes = [0u8; 32];
    for (idx, chunk) in hex.as_bytes().chunks_exact(2).enumerate() {
        let hi = hex_nibble(chunk[0]);
        let lo = hex_nibble(chunk[1]);
        bytes[idx] = (hi << 4) | lo;
    }
    let digest_bytes = DigestBytes::try_new(&bytes).map_err(|_| EvidenceRefusal::InvalidText {
        field: "artifact_sha256",
        reason: "sha256 digest length invalid",
    })?;
    Ok(Digest::new(DigestAlgorithm::Sha256.id(), digest_bytes))
}

const fn hex_nibble(byte: u8) -> u8 {
    match byte {
        b'0'..=b'9' => byte - b'0',
        b'a'..=b'f' => byte - b'a' + 10,
        _ => 0,
    }
}

fn sanitize_token(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for byte in raw.bytes() {
        if byte.is_ascii_graphic() && byte != b'\t' {
            out.push(char::from(byte));
        } else {
            out.push('-');
        }
    }
    if out.is_empty() {
        "none".to_owned()
    } else {
        out
    }
}

fn compute_target_digest(rows: &BTreeMap<String, TargetLedgerRow>) -> Digest {
    let mut preimage = Vec::new();
    preimage.extend_from_slice(b"frankengit/compat-ledger-target/v1\0");
    for row in rows.values() {
        preimage.extend_from_slice(row.id.as_bytes());
        preimage.push(b'\t');
        preimage.extend_from_slice(row.section.tag().as_bytes());
        preimage.push(b'\t');
        preimage.extend_from_slice(row.surface.as_bytes());
        preimage.push(b'\t');
        preimage.extend_from_slice(row.target_status_raw.as_bytes());
        preimage.push(b'\t');
        preimage.extend_from_slice(row.cohort.tag().as_bytes());
        preimage.push(b'\n');
    }
    let hash = sha256_digest(&preimage);
    Digest::new(
        DigestAlgorithm::Sha256.id(),
        DigestBytes::try_new(&hash).expect("SHA-256 fits DigestBytes"),
    )
}

fn compute_generated_digest(
    context: &GenerationContext,
    rows: &BTreeMap<String, LedgerRowResult>,
) -> Digest {
    let mut preimage = Vec::new();
    preimage.extend_from_slice(b"frankengit/compat-ledger-generated/v1\0");
    preimage.extend_from_slice(context.expected_revision.as_bytes());
    preimage.push(b'\t');
    preimage.extend_from_slice(context.expected_toolchain.as_bytes());
    preimage.push(b'\t');
    preimage.extend_from_slice(context.selected_profile.tag().as_bytes());
    preimage.push(b'\n');
    for row in rows.values() {
        preimage.extend_from_slice(row.id.as_bytes());
        preimage.push(b'\t');
        preimage.extend_from_slice(row.status.tag().as_bytes());
        preimage.push(b'\t');
        preimage.extend_from_slice(row.claim_transition.tag().as_bytes());
        preimage.push(b'\t');
        preimage.extend_from_slice(row.last_verified_revision.as_bytes());
        preimage.push(b'\t');
        for art in &row.verdict_artifacts {
            preimage.extend_from_slice(art.producer_id.as_bytes());
            preimage.push(b':');
            preimage.extend_from_slice(art.artifact_sha256.as_bytes());
            preimage.push(b';');
        }
        preimage.push(b'\n');
    }
    let hash = sha256_digest(&preimage);
    Digest::new(
        DigestAlgorithm::Sha256.id(),
        DigestBytes::try_new(&hash).expect("SHA-256 fits DigestBytes"),
    )
}
