#![forbid(unsafe_code)]

//! Finite Cellular Sheaf Cohomology (`H^1`) Coherence Engine & Categorical
//! Descent Repair Planner (`frankengit-ryafl`, `A8`, Family 03 × Family 05).
//!
//! Cures the systemic failure class of **non-gluable local truths** (where
//! individual subsystems pass local checks while disagreeing on canonical
//! `RepositoryAuthorityHead` generation, object-closure commitment, hash
//! domain, or capability-revocation epoch, or where a missing mandatory cover
//! such as `authority.fsqlite` is silently skipped).
//!
//! # Mathematical Model (Pure Rust, Integer-Only, `O(|V| + |E|)`)
//!
//! - **8-cover finite cellular sheaf** `U = {AuthorityHead, ObjectStore,
//!   PackBitmap, LexicalIndex, SymbolIndex, SqlmodelProjection, RevocationMap,
//!   PolicyEpoch}` with explicit `SectionState::{Observed, NotConfigured,
//!   UnobservedCover}`.
//! - **Deterministic restriction maps** `rho_{ij}: Section(U_i) -> Overlap(U_i ∩ U_j)`
//!   evaluated over every declared 1-simplex overlap edge and 2-simplex triple
//!   overlap in `O(|V| + |E|)` time under strict pre-allocation caps
//!   (`MAX_COVER_NODES = 64`, `MAX_OVERLAP_EDGES = 256`).
//! - **Fail-closed unobserved covers:** Any mandatory canonical cover
//!   (`AuthorityHead`, `ObjectStore`, `PolicyEpoch`) or configured cover that
//!   is missing/unreadable/timed-out emits `ObstructionClass::UnobservedCover`
//!   — NEVER returning a false `H^1 == 0`.
//! - **Categorical Descent Repair Plan:** Topologically ordered read-only
//!   remediation always reconciling derived projections DOWNWARD from canonical
//!   `RepositoryAuthorityHead` (`auto_repaired: false`, never rolling back a
//!   higher acknowledged root).

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::{self, Write as _};

use fgit_crypto::sha256_digest;
use fgit_statistics::decision_core::{DecisionDomain, DecisionInput, PPM_SCALE, compiled_matrix};

use crate::galaxy_brain::{ArtifactGraphLinks, CardKind, GalaxyBrainCard, GalaxyBrainRefusal};

/// Pre-allocation ceiling on sheaf cover nodes (`A8` contract).
pub const MAX_COVER_NODES: usize = 64;

/// Pre-allocation ceiling on overlap edges (`A8` contract).
pub const MAX_OVERLAP_EDGES: usize = 256;

/// Pre-allocation ceiling on generated repair plan steps.
pub const MAX_REPAIR_STEPS: usize = 64;

/// Default wall-clock budget for live repository coherence scans (milliseconds).
pub const DEFAULT_COHERENCE_BUDGET_MS: u64 = 5_000;

/// Schema identifier for serialized sheaf coherence reports.
pub const SHEAF_COHERENCE_SCHEMA: &str = "frankengit.sheaf-coherence.v1";

/// Closed eight-cover subsystem taxonomy for repository cellular sheaf coherence.
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub enum CoverNodeKind {
    /// Canonical `RepositoryAuthorityHead` in `authority.fsqlite` (mandatory).
    AuthorityHead,
    /// Canonical local Git object fabric / object-closure custody (mandatory).
    ObjectStore,
    /// Canonical `RepositoryIncarnationConfiguration` & policy epoch (mandatory).
    PolicyEpoch,
    /// Canonical `CapabilityRevocationGeneration` map (optional unless configured).
    RevocationMap,
    /// Derived Roaring reachability bitmap index (`A1`, optional).
    PackBitmap,
    /// Derived persisted lexical index (`derived-index-store`, optional).
    LexicalIndex,
    /// Derived persisted Rust symbol index (`derived-index-store`, optional).
    SymbolIndex,
    /// Derived SQL / admission read-model projection (optional).
    SqlmodelProjection,
}

impl CoverNodeKind {
    /// All eight canonical covers in topological descent order (canonical first, derived last).
    pub const ALL: [Self; 8] = [
        Self::AuthorityHead,
        Self::ObjectStore,
        Self::PolicyEpoch,
        Self::RevocationMap,
        Self::PackBitmap,
        Self::LexicalIndex,
        Self::SymbolIndex,
        Self::SqlmodelProjection,
    ];

    /// Stable lowercase identifier for JSON receipts and witness edges.
    #[must_use]
    pub const fn slug(self) -> &'static str {
        match self {
            Self::AuthorityHead => "authority_head",
            Self::ObjectStore => "object_store",
            Self::PolicyEpoch => "policy_epoch",
            Self::RevocationMap => "revocation_map",
            Self::PackBitmap => "pack_bitmap",
            Self::LexicalIndex => "lexical_index",
            Self::SymbolIndex => "symbol_index",
            Self::SqlmodelProjection => "sqlmodel_projection",
        }
    }

    /// True iff this cover is mandatory canonical truth and may NEVER be `NotConfigured`.
    #[must_use]
    pub const fn is_mandatory_canonical(self) -> bool {
        matches!(
            self,
            Self::AuthorityHead | Self::ObjectStore | Self::PolicyEpoch
        )
    }

    /// Topological descent rank (lower ranks are canonical truth; higher ranks descend from lower).
    #[must_use]
    pub const fn topological_rank(self) -> u8 {
        match self {
            Self::AuthorityHead => 0,
            Self::PolicyEpoch => 1,
            Self::ObjectStore => 2,
            Self::RevocationMap => 3,
            Self::PackBitmap => 4,
            Self::LexicalIndex => 5,
            Self::SymbolIndex => 6,
            Self::SqlmodelProjection => 7,
        }
    }
}

impl fmt::Display for CoverNodeKind {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.slug())
    }
}

/// Typed local section observed on one cover open set `U_i`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct LocalSection {
    /// Authenticated or derived authority head hex identifier.
    pub head_id_hex: String,
    /// Monotonic authority head generation sequence number.
    pub generation_seq: u64,
    /// Native Git hash domain (`"sha1"` or `"sha256"`).
    pub hash_algorithm: String,
    /// Content/root commitment hex digest (e.g. ref_root, closure_root, payload root).
    pub content_digest_hex: String,
    /// Optional branch/HEAD commit OID hex covered by this section.
    pub tip_commit_oid: Option<String>,
    /// Observed capability revocation epoch (`0` if unconfigured).
    pub revocation_epoch: u64,
    /// Observed canonical policy epoch.
    pub policy_epoch: u64,
}

/// Three-state local cover observation distinguishing unconfigured optional
/// derived views from missing/unreadable mandatory or configured covers.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum SectionState {
    /// Cover was live-inspected and produced a verified local section.
    Observed(LocalSection),
    /// Optional derived cover was never enabled/built on this repository
    /// (valid trivial overlap — never triggers false-positive `H^1` failure).
    NotConfigured,
    /// Mandatory canonical cover or previously configured cover was missing,
    /// corrupted, unreadable, or timed out (MUST fail closed with `UnobservedCover`).
    UnobservedCover { reason: String },
}

impl SectionState {
    #[must_use]
    pub const fn tag(&self) -> &'static str {
        match self {
            Self::Observed(_) => "observed",
            Self::NotConfigured => "not_configured",
            Self::UnobservedCover { .. } => "unobserved_cover",
        }
    }
}

/// Severity/cause taxonomy for non-trivial `H^1` gluing obstructions.
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub enum ObstructionClass {
    /// Mandatory or configured cover could not be observed (missing `authority.fsqlite`, timeout, wiped payload).
    UnobservedCover,
    /// Disagreement between canonical truth covers (`AuthorityHead`, `ObjectStore`, `PolicyEpoch`).
    CanonicalCorruption,
    /// Security/revocation skew (`RevocationMap` behind `AuthorityHead` or `SqlmodelProjection` behind `RevocationMap`).
    SecurityRevocationSkew,
    /// Derived index/bitmap/projection skewed behind canonical `AuthorityHead` or wrong hash domain.
    DerivedGenerationSkew,
}

impl ObstructionClass {
    #[must_use]
    pub const fn slug(self) -> &'static str {
        match self {
            Self::UnobservedCover => "unobserved_cover",
            Self::CanonicalCorruption => "canonical_corruption",
            Self::SecurityRevocationSkew => "security_revocation_skew",
            Self::DerivedGenerationSkew => "derived_generation_skew",
        }
    }

    #[must_use]
    pub const fn severity(self) -> &'static str {
        match self {
            Self::UnobservedCover | Self::CanonicalCorruption | Self::SecurityRevocationSkew => {
                "critical"
            }
            Self::DerivedGenerationSkew => "high",
        }
    }
}

impl fmt::Display for ObstructionClass {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.slug())
    }
}

/// Specific restriction rule governing one overlap edge `U_i ∩ U_j`.
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub enum OverlapRule {
    /// `AuthorityHead ∩ ObjectStore`: hash domain and tip commit commitment must agree.
    AuthorityObjectStore,
    /// `AuthorityHead ∩ PolicyEpoch`: head ID, generation, hash domain, and policy epoch must match.
    AuthorityPolicyEpoch,
    /// `AuthorityHead ∩ RevocationMap`: policy epoch and hash domain must agree (revocation epoch <= head epoch).
    AuthorityRevocation,
    /// `AuthorityHead ∩ PackBitmap`: head ID, generation, and hash domain must agree.
    AuthorityPackBitmap,
    /// `PackBitmap ∩ ObjectStore`: hash domain and object-closure commitment must agree.
    PackBitmapObjectStore,
    /// `AuthorityHead ∩ LexicalIndex`: head ID, generation, tip commit, and hash domain must agree.
    AuthorityLexicalIndex,
    /// `AuthorityHead ∩ SymbolIndex`: head ID, generation, tip commit, and hash domain must agree.
    AuthoritySymbolIndex,
    /// `AuthorityHead ∩ SqlmodelProjection`: head ID, generation, hash domain, and policy epoch must agree.
    AuthoritySqlmodel,
    /// `SqlmodelProjection ∩ RevocationMap`: projection revocation epoch must be `>=` active revocation epoch.
    SqlmodelRevocationMonotonic,
    /// `LexicalIndex ∩ SymbolIndex`: paired derived indexes must agree on head ID, tip commit, and hash domain.
    LexicalSymbolParity,
}

impl OverlapRule {
    #[must_use]
    pub const fn slug(self) -> &'static str {
        match self {
            Self::AuthorityObjectStore => "authority_head_cap_object_store",
            Self::AuthorityPolicyEpoch => "authority_head_cap_policy_epoch",
            Self::AuthorityRevocation => "authority_head_cap_revocation_map",
            Self::AuthorityPackBitmap => "authority_head_cap_pack_bitmap",
            Self::PackBitmapObjectStore => "pack_bitmap_cap_object_store",
            Self::AuthorityLexicalIndex => "authority_head_cap_lexical_index",
            Self::AuthoritySymbolIndex => "authority_head_cap_symbol_index",
            Self::AuthoritySqlmodel => "authority_head_cap_sqlmodel_projection",
            Self::SqlmodelRevocationMonotonic => "sqlmodel_projection_cap_revocation_map",
            Self::LexicalSymbolParity => "lexical_index_cap_symbol_index",
        }
    }
}

/// One declared overlap edge between two covers in the cellular sheaf nerve.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct OverlapEdge {
    pub left: CoverNodeKind,
    pub right: CoverNodeKind,
    pub rule: OverlapRule,
}

/// Canonical ten-edge overlap nerve over FrankenGit's eight subsystem covers.
pub const CANONICAL_OVERLAP_EDGES: [OverlapEdge; 10] = [
    OverlapEdge {
        left: CoverNodeKind::AuthorityHead,
        right: CoverNodeKind::ObjectStore,
        rule: OverlapRule::AuthorityObjectStore,
    },
    OverlapEdge {
        left: CoverNodeKind::AuthorityHead,
        right: CoverNodeKind::PolicyEpoch,
        rule: OverlapRule::AuthorityPolicyEpoch,
    },
    OverlapEdge {
        left: CoverNodeKind::AuthorityHead,
        right: CoverNodeKind::RevocationMap,
        rule: OverlapRule::AuthorityRevocation,
    },
    OverlapEdge {
        left: CoverNodeKind::AuthorityHead,
        right: CoverNodeKind::PackBitmap,
        rule: OverlapRule::AuthorityPackBitmap,
    },
    OverlapEdge {
        left: CoverNodeKind::PackBitmap,
        right: CoverNodeKind::ObjectStore,
        rule: OverlapRule::PackBitmapObjectStore,
    },
    OverlapEdge {
        left: CoverNodeKind::AuthorityHead,
        right: CoverNodeKind::LexicalIndex,
        rule: OverlapRule::AuthorityLexicalIndex,
    },
    OverlapEdge {
        left: CoverNodeKind::AuthorityHead,
        right: CoverNodeKind::SymbolIndex,
        rule: OverlapRule::AuthoritySymbolIndex,
    },
    OverlapEdge {
        left: CoverNodeKind::AuthorityHead,
        right: CoverNodeKind::SqlmodelProjection,
        rule: OverlapRule::AuthoritySqlmodel,
    },
    OverlapEdge {
        left: CoverNodeKind::SqlmodelProjection,
        right: CoverNodeKind::RevocationMap,
        rule: OverlapRule::SqlmodelRevocationMonotonic,
    },
    OverlapEdge {
        left: CoverNodeKind::LexicalIndex,
        right: CoverNodeKind::SymbolIndex,
        rule: OverlapRule::LexicalSymbolParity,
    },
];

/// Canonical 2-simplex triple overlaps checked for `rho_{ijk}` cocycle transitivity.
pub const CANONICAL_TRIPLE_OVERLAPS: [(CoverNodeKind, CoverNodeKind, CoverNodeKind); 2] = [
    (
        CoverNodeKind::AuthorityHead,
        CoverNodeKind::LexicalIndex,
        CoverNodeKind::SymbolIndex,
    ),
    (
        CoverNodeKind::AuthorityHead,
        CoverNodeKind::ObjectStore,
        CoverNodeKind::PackBitmap,
    ),
];

/// Input snapshot assembled over the cover set prior to `H^1` cocycle evaluation.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SheafSnapshot {
    pub tenant_id_hex: String,
    pub repository_id_hex: String,
    pub object_format: String,
    pub sections: BTreeMap<CoverNodeKind, SectionState>,
    pub edges: Vec<OverlapEdge>,
}

impl SheafSnapshot {
    /// Creates a snapshot pre-populated with `NotConfigured` on optional covers,
    /// `UnobservedCover` on mandatory canonical covers until observed, and the
    /// canonical ten-edge overlap nerve.
    #[must_use]
    pub fn new(
        tenant_id_hex: impl Into<String>,
        repository_id_hex: impl Into<String>,
        object_format: impl Into<String>,
    ) -> Self {
        let mut sections = BTreeMap::new();
        for kind in CoverNodeKind::ALL {
            let state = if kind.is_mandatory_canonical() {
                SectionState::UnobservedCover {
                    reason: format!("mandatory cover `{kind}` was not inspected"),
                }
            } else {
                SectionState::NotConfigured
            };
            sections.insert(kind, state);
        }
        Self {
            tenant_id_hex: tenant_id_hex.into(),
            repository_id_hex: repository_id_hex.into(),
            object_format: object_format.into(),
            sections,
            edges: CANONICAL_OVERLAP_EDGES.to_vec(),
        }
    }

    /// Sets the observed/unobserved state for one cover node.
    pub fn set_section(&mut self, kind: CoverNodeKind, state: SectionState) {
        self.sections.insert(kind, state);
    }
}

/// Typed refusal if a sheaf input violates pre-allocation ceilings.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SheafRefusal {
    TooManyCoverNodes { observed: usize, max: usize },
    TooManyOverlapEdges { observed: usize, max: usize },
}

impl fmt::Display for SheafRefusal {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::TooManyCoverNodes { observed, max } => write!(
                formatter,
                "sheaf cover node count {observed} exceeds MAX_COVER_NODES ({max})"
            ),
            Self::TooManyOverlapEdges { observed, max } => write!(
                formatter,
                "sheaf overlap edge count {observed} exceeds MAX_OVERLAP_EDGES ({max})"
            ),
        }
    }
}

impl std::error::Error for SheafRefusal {}

/// Minimal failing gluing witness (`H^1` 1-cocycle or 2-simplex obstruction).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ObstructionWitness {
    pub class: ObstructionClass,
    pub cover_left: CoverNodeKind,
    pub cover_right: Option<CoverNodeKind>,
    pub cover_third: Option<CoverNodeKind>,
    pub overlap_label: String,
    pub mismatched_fields: Vec<&'static str>,
    pub expected_canonical: String,
    pub observed_section: String,
    pub detail: String,
}

/// One step in the read-only topologically ordered Categorical Descent Repair Plan.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DescentRepairStep {
    pub order: usize,
    pub phase: &'static str,
    pub target_cover: CoverNodeKind,
    pub command_hint: String,
    pub rationale: String,
}

/// Complete deterministic read-only remediation plan reconciling derived views
/// downward from canonical `RepositoryAuthorityHead` (never silent rollback).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DescentRepairPlan {
    pub steps: Vec<DescentRepairStep>,
    pub auto_repaired: bool,
    pub recommends_full_fsck: bool,
    pub target_generation: Option<u64>,
}

/// Complete deterministic result of `O(|V| + |E|)` cellular sheaf coherence evaluation.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CoherenceReport {
    pub tenant_id_hex: String,
    pub repository_id_hex: String,
    pub object_format: String,
    pub canonical_head_id_hex: Option<String>,
    pub canonical_generation: Option<u64>,
    pub canonical_policy_epoch: Option<u64>,
    pub cover_states: BTreeMap<CoverNodeKind, &'static str>,
    pub edges_evaluated: usize,
    pub triples_evaluated: usize,
    /// True iff `H^1 == 0` (zero gluing obstructions and zero unobserved covers).
    pub h1_trivial: bool,
    /// Exact count of non-trivial `H^1` gluing/unobserved obstructions.
    pub h1_obstruction_rank: usize,
    pub obstructions: Vec<ObstructionWitness>,
    pub repair_plan: DescentRepairPlan,
    /// Canonical SHA-256 commitment over all cover states and obstruction witnesses.
    pub coherence_digest_hex: String,
    pub auto_repaired: bool,
    pub non_claim: &'static str,
}

/// Evaluates exact `O(|V| + |E|)` cellular sheaf cohomology (`H^1`) over `snapshot`,
/// returning [`CoherenceReport`] with minimal [`ObstructionWitness`] entries and a
/// topologically ordered read-only [`DescentRepairPlan`].
pub fn evaluate_sheaf_coherence(snapshot: &SheafSnapshot) -> Result<CoherenceReport, SheafRefusal> {
    if snapshot.sections.len() > MAX_COVER_NODES {
        return Err(SheafRefusal::TooManyCoverNodes {
            observed: snapshot.sections.len(),
            max: MAX_COVER_NODES,
        });
    }
    if snapshot.edges.len() > MAX_OVERLAP_EDGES {
        return Err(SheafRefusal::TooManyOverlapEdges {
            observed: snapshot.edges.len(),
            max: MAX_OVERLAP_EDGES,
        });
    }

    let mut obstructions = Vec::new();
    let mut cover_states = BTreeMap::new();

    // 1. Check all 8 canonical covers: mandatory covers CANNOT be NotConfigured,
    //    and ANY UnobservedCover MUST fail closed (curing FG-051b silent-skip!).
    for kind in CoverNodeKind::ALL {
        match snapshot.sections.get(&kind) {
            Some(SectionState::Observed(_)) => {
                cover_states.insert(kind, "observed");
            }
            Some(SectionState::NotConfigured) | None if !kind.is_mandatory_canonical() => {
                cover_states.insert(kind, "not_configured");
            }
            Some(SectionState::NotConfigured) | None => {
                cover_states.insert(kind, "unobserved_cover");
                obstructions.push(ObstructionWitness {
                    class: ObstructionClass::UnobservedCover,
                    cover_left: kind,
                    cover_right: None,
                    cover_third: None,
                    overlap_label: format!("{kind}:mandatory_presence"),
                    mismatched_fields: vec!["cover_presence"],
                    expected_canonical: "observed_canonical_section".to_owned(),
                    observed_section: "absent".to_owned(),
                    detail: format!(
                        "mandatory canonical cover `{kind}` is absent or skipped; fail closed"
                    ),
                });
            }
            Some(SectionState::UnobservedCover { reason }) => {
                cover_states.insert(kind, "unobserved_cover");
                obstructions.push(ObstructionWitness {
                    class: ObstructionClass::UnobservedCover,
                    cover_left: kind,
                    cover_right: None,
                    cover_third: None,
                    overlap_label: format!("{kind}:unobserved"),
                    mismatched_fields: vec!["cover_observability"],
                    expected_canonical: "readable_verified_section".to_owned(),
                    observed_section: format!("unobserved:{reason}"),
                    detail: format!("cover `{kind}` could not be observed: {reason}"),
                });
            }
        }
    }

    // 2. Evaluate Čech 0-cochain coboundary delta^0(s)_{ij} = (rho_{ij}(s_i) != rho_{ji}(s_j))
    //    across every declared 1-simplex overlap edge in O(|E|).
    let mut edges_evaluated = 0usize;
    for edge in &snapshot.edges {
        edges_evaluated = edges_evaluated.saturating_add(1);
        let (Some(SectionState::Observed(left)), Some(SectionState::Observed(right))) = (
            snapshot.sections.get(&edge.left),
            snapshot.sections.get(&edge.right),
        ) else {
            continue;
        };
        if let Some(witness) = check_overlap_edge(*edge, left, right) {
            obstructions.push(witness);
        }
    }

    // 3. Evaluate canonical 2-simplex triple overlaps rho_{ijk} for cocycle transitivity.
    let mut triples_evaluated = 0usize;
    for &(a, b, c) in &CANONICAL_TRIPLE_OVERLAPS {
        triples_evaluated = triples_evaluated.saturating_add(1);
        if let (
            Some(SectionState::Observed(sa)),
            Some(SectionState::Observed(sb)),
            Some(SectionState::Observed(sc)),
        ) = (
            snapshot.sections.get(&a),
            snapshot.sections.get(&b),
            snapshot.sections.get(&c),
        ) && let Some(witness) = check_triple_overlap((a, sa), (b, sb), (c, sc))
        {
            obstructions.push(witness);
        }
    }

    // Deterministic canonical ordering of obstructions.
    obstructions.sort_by(|x, y| {
        (x.class, x.cover_left, x.cover_right, &x.overlap_label).cmp(&(
            y.class,
            y.cover_left,
            y.cover_right,
            &y.overlap_label,
        ))
    });

    let (canonical_head_id_hex, canonical_generation, canonical_policy_epoch) =
        match snapshot.sections.get(&CoverNodeKind::AuthorityHead) {
            Some(SectionState::Observed(auth)) => (
                Some(auth.head_id_hex.clone()),
                Some(auth.generation_seq),
                Some(auth.policy_epoch),
            ),
            _ => (None, None, None),
        };

    let repair_plan = build_categorical_descent_plan(
        &obstructions,
        canonical_generation,
        canonical_head_id_hex.as_deref(),
    );

    let h1_obstruction_rank = obstructions.len();
    let h1_trivial = h1_obstruction_rank == 0;

    let mut preimage = Vec::with_capacity(512);
    preimage.extend_from_slice(b"frankengit/sheaf-coherence/v1\0");
    preimage.extend_from_slice(snapshot.tenant_id_hex.as_bytes());
    preimage.push(0);
    preimage.extend_from_slice(snapshot.repository_id_hex.as_bytes());
    preimage.push(0);
    preimage.extend_from_slice(snapshot.object_format.as_bytes());
    for (k, st) in &cover_states {
        preimage.push(0);
        preimage.extend_from_slice(k.slug().as_bytes());
        preimage.push(b'=');
        preimage.extend_from_slice(st.as_bytes());
    }
    for obs in &obstructions {
        preimage.push(0);
        preimage.extend_from_slice(obs.class.slug().as_bytes());
        preimage.push(b':');
        preimage.extend_from_slice(obs.overlap_label.as_bytes());
        preimage.push(b':');
        preimage.extend_from_slice(obs.expected_canonical.as_bytes());
        preimage.push(b'!');
        preimage.extend_from_slice(obs.observed_section.as_bytes());
    }
    let digest = sha256_digest(&preimage);
    let coherence_digest_hex = hex_encode(&digest);

    Ok(CoherenceReport {
        tenant_id_hex: snapshot.tenant_id_hex.clone(),
        repository_id_hex: snapshot.repository_id_hex.clone(),
        object_format: snapshot.object_format.clone(),
        canonical_head_id_hex,
        canonical_generation,
        canonical_policy_epoch,
        cover_states,
        edges_evaluated,
        triples_evaluated,
        h1_trivial,
        h1_obstruction_rank,
        obstructions,
        repair_plan,
        coherence_digest_hex,
        auto_repaired: false,
        non_claim: "Single-node read-only cellular sheaf H^1 gluing check over the eight declared repository covers; diagnoses skew without auto-mutating canonical authority or proving multi-region consensus.",
    })
}

fn check_overlap_edge(
    edge: OverlapEdge,
    left: &LocalSection,
    right: &LocalSection,
) -> Option<ObstructionWitness> {
    let mut mismatched = Vec::new();
    match edge.rule {
        OverlapRule::AuthorityObjectStore => {
            if left.hash_algorithm != right.hash_algorithm {
                mismatched.push("hash_algorithm");
            }
            if left.tip_commit_oid.is_some()
                && right.tip_commit_oid.is_some()
                && left.tip_commit_oid != right.tip_commit_oid
            {
                mismatched.push("tip_commit_oid");
            }
            if !left.content_digest_hex.is_empty()
                && !right.content_digest_hex.is_empty()
                && left.content_digest_hex != right.content_digest_hex
            {
                mismatched.push("content_digest");
            }
        }
        OverlapRule::AuthorityPolicyEpoch => {
            if left.head_id_hex != right.head_id_hex {
                mismatched.push("head_id");
            }
            if left.generation_seq != right.generation_seq {
                mismatched.push("generation_seq");
            }
            if left.hash_algorithm != right.hash_algorithm {
                mismatched.push("hash_algorithm");
            }
            if left.policy_epoch != right.policy_epoch {
                mismatched.push("policy_epoch");
            }
        }
        OverlapRule::AuthorityRevocation => {
            if left.hash_algorithm != right.hash_algorithm {
                mismatched.push("hash_algorithm");
            }
            if right.policy_epoch > left.policy_epoch
                || right.revocation_epoch > left.policy_epoch
                || (left.revocation_epoch > 0 && right.revocation_epoch != left.revocation_epoch)
            {
                mismatched.push("revocation_epoch");
            }
        }
        OverlapRule::AuthorityPackBitmap => {
            if left.hash_algorithm != right.hash_algorithm {
                mismatched.push("hash_algorithm");
            }
            if left.head_id_hex != right.head_id_hex {
                mismatched.push("head_id");
            }
            if left.generation_seq != right.generation_seq {
                mismatched.push("generation_seq");
            }
        }
        OverlapRule::PackBitmapObjectStore => {
            if left.hash_algorithm != right.hash_algorithm {
                mismatched.push("hash_algorithm");
            }
            if !left.content_digest_hex.is_empty()
                && !right.content_digest_hex.is_empty()
                && left.content_digest_hex != right.content_digest_hex
            {
                mismatched.push("object_closure_root");
            }
        }
        OverlapRule::AuthorityLexicalIndex | OverlapRule::AuthoritySymbolIndex => {
            if left.hash_algorithm != right.hash_algorithm {
                mismatched.push("hash_algorithm");
            }
            if left.head_id_hex != right.head_id_hex {
                mismatched.push("head_id");
            }
            if left.generation_seq != right.generation_seq {
                mismatched.push("generation_seq");
            }
            if left.tip_commit_oid.is_some() && left.tip_commit_oid != right.tip_commit_oid {
                mismatched.push("tip_commit_oid");
            }
        }
        OverlapRule::AuthoritySqlmodel => {
            if left.hash_algorithm != right.hash_algorithm {
                mismatched.push("hash_algorithm");
            }
            if left.head_id_hex != right.head_id_hex {
                mismatched.push("head_id");
            }
            if left.generation_seq != right.generation_seq {
                mismatched.push("generation_seq");
            }
            if left.policy_epoch != right.policy_epoch {
                mismatched.push("policy_epoch");
            }
        }
        OverlapRule::SqlmodelRevocationMonotonic => {
            // SqlmodelProjection (left) must NOT lag behind active RevocationMap (right)!
            if left.revocation_epoch < right.revocation_epoch {
                mismatched.push("revocation_epoch");
            }
            if left.policy_epoch < right.policy_epoch {
                mismatched.push("policy_epoch");
            }
        }
        OverlapRule::LexicalSymbolParity => {
            if left.hash_algorithm != right.hash_algorithm {
                mismatched.push("hash_algorithm");
            }
            if left.head_id_hex != right.head_id_hex {
                mismatched.push("head_id");
            }
            if left.tip_commit_oid != right.tip_commit_oid {
                mismatched.push("tip_commit_oid");
            }
        }
    }

    if mismatched.is_empty() {
        return None;
    }

    let class = match edge.rule {
        OverlapRule::AuthorityObjectStore | OverlapRule::AuthorityPolicyEpoch => {
            ObstructionClass::CanonicalCorruption
        }
        OverlapRule::AuthorityRevocation | OverlapRule::SqlmodelRevocationMonotonic => {
            ObstructionClass::SecurityRevocationSkew
        }
        OverlapRule::AuthorityPackBitmap
        | OverlapRule::PackBitmapObjectStore
        | OverlapRule::AuthorityLexicalIndex
        | OverlapRule::AuthoritySymbolIndex
        | OverlapRule::AuthoritySqlmodel
        | OverlapRule::LexicalSymbolParity => ObstructionClass::DerivedGenerationSkew,
    };

    Some(ObstructionWitness {
        class,
        cover_left: edge.left,
        cover_right: Some(edge.right),
        cover_third: None,
        overlap_label: edge.rule.slug().to_owned(),
        mismatched_fields: mismatched.clone(),
        expected_canonical: format!(
            "head={} gen={} alg={} policy={} rev={} tip={}",
            left.head_id_hex,
            left.generation_seq,
            left.hash_algorithm,
            left.policy_epoch,
            left.revocation_epoch,
            left.tip_commit_oid.as_deref().unwrap_or("none"),
        ),
        observed_section: format!(
            "head={} gen={} alg={} policy={} rev={} tip={}",
            right.head_id_hex,
            right.generation_seq,
            right.hash_algorithm,
            right.policy_epoch,
            right.revocation_epoch,
            right.tip_commit_oid.as_deref().unwrap_or("none"),
        ),
        detail: format!(
            "H^1 overlap obstruction on {} ∩ {}: mismatched {:?}",
            edge.left, edge.right, mismatched
        ),
    })
}

fn check_triple_overlap(
    a: (CoverNodeKind, &LocalSection),
    b: (CoverNodeKind, &LocalSection),
    c: (CoverNodeKind, &LocalSection),
) -> Option<ObstructionWitness> {
    let mut mismatched = Vec::new();
    if !(a.1.hash_algorithm == b.1.hash_algorithm && b.1.hash_algorithm == c.1.hash_algorithm) {
        mismatched.push("hash_algorithm");
    }
    if !(a.1.head_id_hex == b.1.head_id_hex && b.1.head_id_hex == c.1.head_id_hex)
        && a.0 == CoverNodeKind::AuthorityHead
        && b.0 == CoverNodeKind::LexicalIndex
        && c.0 == CoverNodeKind::SymbolIndex
    {
        mismatched.push("triple_head_id");
    }
    if mismatched.is_empty() {
        return None;
    }
    Some(ObstructionWitness {
        class: ObstructionClass::DerivedGenerationSkew,
        cover_left: a.0,
        cover_right: Some(b.0),
        cover_third: Some(c.0),
        overlap_label: format!("{}_cap_{}_cap_{}", a.0, b.0, c.0),
        mismatched_fields: mismatched,
        expected_canonical: format!("head={} alg={}", a.1.head_id_hex, a.1.hash_algorithm),
        observed_section: format!(
            "{}:(head={},alg={})|{}:(head={},alg={})",
            b.0, b.1.head_id_hex, b.1.hash_algorithm, c.0, c.1.head_id_hex, c.1.hash_algorithm
        ),
        detail: format!(
            "2-simplex cocycle failure across ({}, {}, {})",
            a.0, b.0, c.0
        ),
    })
}

fn build_categorical_descent_plan(
    obstructions: &[ObstructionWitness],
    canonical_gen: Option<u64>,
    canonical_head: Option<&str>,
) -> DescentRepairPlan {
    if obstructions.is_empty() {
        return DescentRepairPlan {
            steps: Vec::new(),
            auto_repaired: false,
            recommends_full_fsck: false,
            target_generation: canonical_gen,
        };
    }

    let mut steps = Vec::new();
    let mut skewed_derived: BTreeSet<CoverNodeKind> = BTreeSet::new();
    let mut needs_fsck = false;
    let mut needs_revocation_refresh = false;

    for obs in obstructions {
        match obs.class {
            ObstructionClass::UnobservedCover => {
                if obs.cover_left.is_mandatory_canonical() {
                    needs_fsck = true;
                } else {
                    skewed_derived.insert(obs.cover_left);
                }
            }
            ObstructionClass::CanonicalCorruption => {
                needs_fsck = true;
            }
            ObstructionClass::SecurityRevocationSkew => {
                needs_revocation_refresh = true;
                if let Some(right) = obs.cover_right
                    && !right.is_mandatory_canonical()
                {
                    skewed_derived.insert(right);
                }
                if !obs.cover_left.is_mandatory_canonical() {
                    skewed_derived.insert(obs.cover_left);
                }
            }
            ObstructionClass::DerivedGenerationSkew => {
                for cover in [Some(obs.cover_left), obs.cover_right, obs.cover_third]
                    .into_iter()
                    .flatten()
                {
                    if !cover.is_mandatory_canonical() {
                        skewed_derived.insert(cover);
                    }
                }
            }
        }
    }

    let gen_tag = canonical_gen.map_or_else(|| "unknown".to_owned(), |g| format!("gen={g}"));
    let head_tag = canonical_head.unwrap_or("unverified");

    // Step 1: Halt serving skewed derived views immediately (never serve stale/unrevoked projections).
    if !skewed_derived.is_empty() || needs_revocation_refresh {
        steps.push(DescentRepairStep {
            order: steps.len() + 1,
            phase: "halt_skewed_derived_reads",
            target_cover: CoverNodeKind::AuthorityHead,
            command_hint: "Engage degraded read-only freshness gate (do not claim fresh derived projections)".to_owned(),
            rationale: "Prevent serving non-gluable derived projections or stale revocation views before downward descent completes.".to_owned(),
        });
    }

    // Step 2: Authenticate canonical AuthorityHead / run full fsck if canonical cover missing or corrupt.
    if needs_fsck {
        steps.push(DescentRepairStep {
            order: steps.len() + 1,
            phase: "verify_canonical_authority_and_objects",
            target_cover: CoverNodeKind::AuthorityHead,
            command_hint: "fg doctor <storage-root> <tenant> <repo> --json && restore missing canonical custody from verified backup (NEVER silently roll back a higher acknowledged root)".to_owned(),
            rationale: "Mandatory canonical cover is unobserved or corrupted; canonical authority must be restored before any derived rebuild.".to_owned(),
        });
    } else {
        steps.push(DescentRepairStep {
            order: steps.len() + 1,
            phase: "authenticate_canonical_basis",
            target_cover: CoverNodeKind::AuthorityHead,
            command_hint: format!("Authenticate canonical RepositoryAuthorityHead@{gen_tag} (head={head_tag})"),
            rationale: "Anchor all downward categorical descent steps to one exact authenticated canonical authority generation.".to_owned(),
        });
    }

    // Step 3: Rebuild skewed derived covers strictly in topological rank order (canonical -> derived).
    let mut ordered_derived: Vec<CoverNodeKind> = skewed_derived.into_iter().collect();
    ordered_derived.sort_by_key(|k| k.topological_rank());
    for cover in ordered_derived {
        if steps.len() + 1 >= MAX_REPAIR_STEPS {
            break;
        }
        let (phase, hint) = match cover {
            CoverNodeKind::RevocationMap => (
                "reconcile_revocation_map",
                format!(
                    "Re-read canonical CapabilityRevocationGeneration@{gen_tag} and invalidate stale capability caches"
                ),
            ),
            CoverNodeKind::PackBitmap => (
                "rebuild_pack_bitmap",
                format!("Rebuild Roaring reachability bitmap from verified ObjectStore@{gen_tag}"),
            ),
            CoverNodeKind::LexicalIndex => (
                "rebuild_lexical_index",
                format!("fg index build <storage-root> <tenant> <repo> <ref> (target @{gen_tag})"),
            ),
            CoverNodeKind::SymbolIndex => (
                "rebuild_symbol_index",
                format!(
                    "fg symbol-index build <storage-root> <tenant> <repo> <ref> (target @{gen_tag})"
                ),
            ),
            CoverNodeKind::SqlmodelProjection => (
                "rebuild_sqlmodel_projection",
                format!(
                    "Re-materialize SQL read-model projection downward from AuthorityHead@{gen_tag} and current RevocationMap"
                ),
            ),
            _ => (
                "inspect_canonical_cover",
                format!("Inspect cover `{cover}` against AuthorityHead@{gen_tag}"),
            ),
        };
        steps.push(DescentRepairStep {
            order: steps.len() + 1,
            phase,
            target_cover: cover,
            command_hint: hint,
            rationale: format!(
                "Reconcile `{cover}` strictly downward from canonical AuthorityHead@{gen_tag}."
            ),
        });
    }

    // Step 4: Re-verify global gluing H^1 == 0.
    steps.push(DescentRepairStep {
        order: steps.len() + 1,
        phase: "reverify_sheaf_coherence",
        target_cover: CoverNodeKind::AuthorityHead,
        command_hint: "fg doctor <storage-root> <tenant> <repo> --check-coherence --json"
            .to_owned(),
        rationale: "Confirm all declared overlaps glue cleanly with H^1 == 0.".to_owned(),
    });

    DescentRepairPlan {
        steps,
        auto_repaired: false,
        recommends_full_fsck: needs_fsck,
        target_generation: canonical_gen,
    }
}

impl CoherenceReport {
    /// Emits an `A11` `obstruction_witness` [`GalaxyBrainCard`] bound to this coherence report.
    pub fn to_galaxy_brain_card(
        &self,
        trace_id: &str,
        git_sha: &str,
    ) -> Result<GalaxyBrainCard, GalaxyBrainRefusal> {
        let matrix = compiled_matrix(DecisionDomain::StorageRepair);
        let has_critical = self.obstructions.iter().any(|o| {
            matches!(
                o.class,
                ObstructionClass::UnobservedCover
                    | ObstructionClass::CanonicalCorruption
                    | ObstructionClass::SecurityRevocationSkew
            )
        });
        let posterior: [u64; 3] = if self.h1_trivial {
            [PPM_SCALE, 0, 0]
        } else if has_critical {
            [0, 100_000, 900_000]
        } else {
            [0, 800_000, 200_000]
        };
        let outcome = matrix.evaluate(DecisionInput::calibrated(&posterior, 16, 1));
        let card_format = if self.object_format == "sha256" {
            "sha256"
        } else {
            "sha1"
        };
        let resolved_sha = if git_sha.is_empty() {
            if card_format == "sha256" {
                "0000000000000000000000000000000000000000000000000000000000000000"
            } else {
                "0000000000000000000000000000000000000000"
            }
        } else {
            git_sha
        };
        let links = ArtifactGraphLinks::try_new(
            "CLM-SHEAF-H1-COHERENCE",
            format!("sheaf-h1-rank-{}", self.h1_obstruction_rank),
            outcome.policy_id_hex(),
            trace_id,
            resolved_sha,
            card_format,
        )?;
        let state_tag = if self.h1_trivial {
            "h1_trivial_global_section_exists"
        } else {
            "h1_non_trivial_obstruction_witness_emitted"
        };
        GalaxyBrainCard::from_decision_outcome(
            CardKind::ObstructionWitness,
            &outcome,
            &posterior,
            links,
            &[
                state_tag,
                "categorical_descent_read_only_never_auto_mutates",
            ],
        )
    }

    /// Deterministic canonical JSON representation of the sheaf coherence report.
    #[must_use]
    pub fn to_json(&self) -> String {
        let mut out = String::with_capacity(1024);
        let _ = write!(
            out,
            "{{\"schema\":\"{SHEAF_COHERENCE_SCHEMA}\",\"schema_version\":1,\"tenant_id\":{},\"repository_id\":{},\"object_format\":{},\"canonical_head_id\":{},\"canonical_generation\":{},\"canonical_policy_epoch\":{},\"edges_evaluated\":{},\"triples_evaluated\":{},\"h1_trivial\":{},\"h1_obstruction_rank\":{},\"auto_repaired\":{},\"coherence_digest_sha256\":{},\"cover_states\":{{",
            json_quote(&self.tenant_id_hex),
            json_quote(&self.repository_id_hex),
            json_quote(&self.object_format),
            opt_str_json(self.canonical_head_id_hex.as_deref()),
            opt_u64_json(self.canonical_generation),
            opt_u64_json(self.canonical_policy_epoch),
            self.edges_evaluated,
            self.triples_evaluated,
            self.h1_trivial,
            self.h1_obstruction_rank,
            self.auto_repaired,
            json_quote(&self.coherence_digest_hex),
        );
        for (idx, (cover, state)) in self.cover_states.iter().enumerate() {
            if idx > 0 {
                out.push(',');
            }
            let _ = write!(out, "\"{}\":\"{}\"", cover.slug(), state);
        }
        out.push_str("},\"obstructions\":[");
        for (idx, obs) in self.obstructions.iter().enumerate() {
            if idx > 0 {
                out.push(',');
            }
            let _ = write!(
                out,
                "{{\"class\":\"{}\",\"severity\":\"{}\",\"cover_left\":\"{}\",\"cover_right\":{},\"cover_third\":{},\"overlap_label\":{},\"mismatched_fields\":[",
                obs.class.slug(),
                obs.class.severity(),
                obs.cover_left.slug(),
                opt_str_json(obs.cover_right.map(CoverNodeKind::slug)),
                opt_str_json(obs.cover_third.map(CoverNodeKind::slug)),
                json_quote(&obs.overlap_label),
            );
            for (f_idx, field) in obs.mismatched_fields.iter().enumerate() {
                if f_idx > 0 {
                    out.push(',');
                }
                let _ = write!(out, "\"{field}\"");
            }
            let _ = write!(
                out,
                "],\"expected_canonical\":{},\"observed_section\":{},\"detail\":{}}}",
                json_quote(&obs.expected_canonical),
                json_quote(&obs.observed_section),
                json_quote(&obs.detail),
            );
        }
        let _ = write!(
            out,
            "],\"descent_repair_plan\":{{\"auto_repaired\":{},\"recommends_full_fsck\":{},\"target_generation\":{},\"steps\":[",
            self.repair_plan.auto_repaired,
            self.repair_plan.recommends_full_fsck,
            opt_u64_json(self.repair_plan.target_generation),
        );
        for (idx, step) in self.repair_plan.steps.iter().enumerate() {
            if idx > 0 {
                out.push(',');
            }
            let _ = write!(
                out,
                "{{\"order\":{},\"phase\":\"{}\",\"target_cover\":\"{}\",\"command_hint\":{},\"rationale\":{}}}",
                step.order,
                step.phase,
                step.target_cover.slug(),
                json_quote(&step.command_hint),
                json_quote(&step.rationale),
            );
        }
        let _ = write!(out, "]}},\"non_claim\":{}}}", json_quote(self.non_claim));
        out
    }
}

fn hex_encode(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        let _ = write!(out, "{byte:02x}");
    }
    out
}

fn opt_u64_json(value: Option<u64>) -> String {
    match value {
        Some(v) => v.to_string(),
        None => "null".to_owned(),
    }
}

fn opt_str_json(value: Option<&str>) -> String {
    match value {
        Some(s) => json_quote(s),
        None => "null".to_owned(),
    }
}

fn json_quote(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len() + 2);
    out.push('"');
    for ch in raw.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                let _ = write!(out, "\\u{:04x}", c as u32);
            }
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn coherent_section(
        alg: &str,
        head: &str,
        generation: u64,
        policy: u64,
        rev: u64,
    ) -> LocalSection {
        LocalSection {
            head_id_hex: head.to_owned(),
            generation_seq: generation,
            hash_algorithm: alg.to_owned(),
            content_digest_hex: "aa".repeat(32),
            tip_commit_oid: Some(if alg == "sha256" {
                "bb".repeat(32)
            } else {
                "bb".repeat(20)
            }),
            revocation_epoch: rev,
            policy_epoch: policy,
        }
    }

    fn coherent_snapshot(alg: &str) -> SheafSnapshot {
        let mut snap = SheafSnapshot::new("11".repeat(16), "22".repeat(16), alg);
        let base = coherent_section(alg, &"cc".repeat(32), 42, 7, 3);
        for kind in CoverNodeKind::ALL {
            snap.set_section(kind, SectionState::Observed(base.clone()));
        }
        snap
    }

    #[test]
    fn coherent_snapshot_and_fresh_optional_not_configured_have_h1_zero() {
        for alg in ["sha1", "sha256"] {
            let full = coherent_snapshot(alg);
            let rep = evaluate_sheaf_coherence(&full).expect("evaluate coherent");
            assert!(rep.h1_trivial, "{alg}: expected H^1 == 0, got {rep:?}");
            assert_eq!(rep.h1_obstruction_rank, 0);
            assert!(rep.repair_plan.steps.is_empty());
            assert!(!rep.auto_repaired);
            let card = rep
                .to_galaxy_brain_card("trace-a8-ok", "")
                .expect("galaxy brain card");
            assert_eq!(card.card_kind, CardKind::ObstructionWitness);

            // Fresh repo: mandatory canonical covers observed, optional derived covers NotConfigured.
            let mut fresh = SheafSnapshot::new("11".repeat(16), "22".repeat(16), alg);
            let base = coherent_section(alg, &"dd".repeat(32), 1, 1, 0);
            fresh.set_section(
                CoverNodeKind::AuthorityHead,
                SectionState::Observed(base.clone()),
            );
            fresh.set_section(
                CoverNodeKind::ObjectStore,
                SectionState::Observed(base.clone()),
            );
            fresh.set_section(CoverNodeKind::PolicyEpoch, SectionState::Observed(base));
            let fresh_rep = evaluate_sheaf_coherence(&fresh).expect("evaluate fresh");
            assert!(fresh_rep.h1_trivial);
            assert_eq!(
                fresh_rep.cover_states.get(&CoverNodeKind::LexicalIndex),
                Some(&"not_configured")
            );
        }
    }

    #[test]
    fn detects_every_skew_class_and_unobserved_cover_with_topological_descent_plan() {
        for alg in ["sha1", "sha256"] {
            // 1. Unobserved mandatory authority.fsqlite cover MUST fail closed (never silent skip!).
            let mut missing_auth = coherent_snapshot(alg);
            missing_auth.set_section(
                CoverNodeKind::AuthorityHead,
                SectionState::UnobservedCover {
                    reason: "authority.fsqlite missing or unreadable".to_owned(),
                },
            );
            let r_unobs = evaluate_sheaf_coherence(&missing_auth).unwrap();
            assert!(!r_unobs.h1_trivial);
            assert!(
                r_unobs
                    .obstructions
                    .iter()
                    .any(|o| o.class == ObstructionClass::UnobservedCover
                        && o.cover_left == CoverNodeKind::AuthorityHead)
            );
            assert!(r_unobs.repair_plan.recommends_full_fsck);
            assert!(!r_unobs.repair_plan.auto_repaired);

            // 2. Stale LexicalIndex generation skew.
            let mut stale_lex = coherent_snapshot(alg);
            let mut lex = coherent_section(alg, &"12".repeat(32), 40, 7, 3);
            lex.tip_commit_oid = Some(if alg == "sha256" {
                "ee".repeat(32)
            } else {
                "ee".repeat(20)
            });
            stale_lex.set_section(CoverNodeKind::LexicalIndex, SectionState::Observed(lex));
            let r_lex = evaluate_sheaf_coherence(&stale_lex).unwrap();
            assert!(!r_lex.h1_trivial);
            assert!(
                r_lex
                    .obstructions
                    .iter()
                    .any(|o| o.class == ObstructionClass::DerivedGenerationSkew
                        && o.cover_right == Some(CoverNodeKind::LexicalIndex))
            );
            assert!(
                r_lex
                    .repair_plan
                    .steps
                    .iter()
                    .any(|s| s.phase == "rebuild_lexical_index")
            );
            assert!(!r_lex.repair_plan.recommends_full_fsck);

            // 3. Stale revocation epoch on SqlmodelProjection -> SecurityRevocationSkew.
            let mut rev_skew = coherent_snapshot(alg);
            let sql_stale = coherent_section(alg, &"cc".repeat(32), 42, 7, 1); // rev=1 < active rev=3
            rev_skew.set_section(
                CoverNodeKind::SqlmodelProjection,
                SectionState::Observed(sql_stale),
            );
            let r_rev = evaluate_sheaf_coherence(&rev_skew).unwrap();
            assert!(!r_rev.h1_trivial);
            assert!(
                r_rev
                    .obstructions
                    .iter()
                    .any(|o| o.class == ObstructionClass::SecurityRevocationSkew)
            );

            // 4. Cross-hash-domain PackBitmap skew (SHA-256 bitmap on SHA-1 repo or vice versa).
            let mut cross_alg = coherent_snapshot(alg);
            let wrong_alg = if alg == "sha1" { "sha256" } else { "sha1" };
            let bad_bm = coherent_section(wrong_alg, &"cc".repeat(32), 42, 7, 3);
            cross_alg.set_section(CoverNodeKind::PackBitmap, SectionState::Observed(bad_bm));
            let r_bm = evaluate_sheaf_coherence(&cross_alg).unwrap();
            assert!(!r_bm.h1_trivial);
            assert!(
                r_bm.obstructions
                    .iter()
                    .any(|o| o.mismatched_fields.contains(&"hash_algorithm"))
            );

            // 5. Canonical corruption: AuthorityHead vs PolicyEpoch mismatch.
            let mut pol_corrupt = coherent_snapshot(alg);
            let bad_pol = coherent_section(alg, &"cc".repeat(32), 42, 99, 3);
            pol_corrupt.set_section(CoverNodeKind::PolicyEpoch, SectionState::Observed(bad_pol));
            let r_pol = evaluate_sheaf_coherence(&pol_corrupt).unwrap();
            assert!(!r_pol.h1_trivial);
            assert!(
                r_pol
                    .obstructions
                    .iter()
                    .any(|o| o.class == ObstructionClass::CanonicalCorruption)
            );
            assert!(r_pol.repair_plan.recommends_full_fsck);

            // 6. Topological repair order check when multiple derived covers skew simultaneously.
            let mut multi = coherent_snapshot(alg);
            multi.set_section(
                CoverNodeKind::SqlmodelProjection,
                SectionState::Observed(coherent_section(alg, &"00".repeat(32), 10, 7, 1)),
            );
            multi.set_section(
                CoverNodeKind::PackBitmap,
                SectionState::Observed(coherent_section(alg, &"00".repeat(32), 10, 7, 3)),
            );
            multi.set_section(
                CoverNodeKind::LexicalIndex,
                SectionState::Observed(coherent_section(alg, &"00".repeat(32), 10, 7, 3)),
            );
            let r_multi = evaluate_sheaf_coherence(&multi).unwrap();
            let rebuild_ranks: Vec<u8> = r_multi
                .repair_plan
                .steps
                .iter()
                .filter(|s| s.phase.starts_with("rebuild_") || s.phase.starts_with("reconcile_"))
                .map(|s| s.target_cover.topological_rank())
                .collect();
            assert!(rebuild_ranks.len() >= 3);
            assert!(
                rebuild_ranks.windows(2).all(|w| w[0] <= w[1]),
                "repair steps must follow topological descent order: {rebuild_ranks:?}"
            );
            assert!(r_multi.to_json().contains(SHEAF_COHERENCE_SCHEMA));
        }
    }

    #[test]
    fn enforces_preallocation_edge_bound() {
        let mut snap = coherent_snapshot("sha1");
        snap.edges = vec![CANONICAL_OVERLAP_EDGES[0]; MAX_OVERLAP_EDGES + 1];
        assert_eq!(
            evaluate_sheaf_coherence(&snap),
            Err(SheafRefusal::TooManyOverlapEdges {
                observed: MAX_OVERLAP_EDGES + 1,
                max: MAX_OVERLAP_EDGES,
            })
        );
    }
}
