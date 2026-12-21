//! Artifact Graph bindings and Galaxy-Brain Transparency Card engine
//! (`frankengit-gj1zu`, `A11`).
//!
//! Binds every adaptive decision record from [`fgit_statistics::decision_core`]
//! (and downstream alien-artifact engines `A2`..`A14`) to explicit Artifact Graph
//! identifiers `(claim_id, evidence_id, policy_id, trace_id, git_sha)` and renders
//! a versioned, SHA-256-committed [`GalaxyBrainCard`] in deterministic canonical
//! JSON and clean Unicode math box notation (`Σ Π α β λ ≤ ≥`) with zero LaTeX
//! dependency and zero floating-point arithmetic.

use core::fmt;
use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;

use fgit_crypto::sha256_digest;
use fgit_statistics::decision_core::{
    CompiledLossMatrix, CounterfactualFlip, DecisionOutcome, MAX_EVIDENCE_TERMS, compiled_matrix,
};

/// Schema version for [`GalaxyBrainCard`].
pub const GALAXY_BRAIN_SCHEMA_VERSION: u16 = 1;

/// Maximum serialized canonical JSON size for one Galaxy-Brain card (`16 KiB`).
pub const MAX_CARD_BYTES: usize = 16 * 1024;

/// Maximum structured key/value terms attached to one card (`MAX_EVIDENCE_TERMS = 64`).
pub const MAX_CARD_VALUES: usize = MAX_EVIDENCE_TERMS;

/// Maximum explicit assumptions declared on one card.
pub const MAX_CARD_ASSUMPTIONS: usize = 32;

/// Maximum byte length of a single text field inside a card.
pub const MAX_CARD_FIELD_BYTES: usize = 2048;

/// All eight required Galaxy-Brain transparency card families (`frankengit-gj1zu`).
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub enum CardKind {
    /// Expected-loss Bayesian posterior core (`a* = argmin_a Σ_s L(a, s)·P_ppm(s)`).
    PosteriorCore,
    /// Split / Mondrian Conformal Risk Control budget envelope (`A6`).
    ConformalBudget,
    /// Anytime-valid martingale E-Process & e-FDR stopping gate (`B10`/`15zs`/`A6`).
    EFdr,
    /// Cellular sheaf cohomology `H¹` obstruction witness & descent repair (`A8`).
    ObstructionWitness,
    /// CUSUM / Page-Hinkley / Lyapunov regime transition card (`A6`/`3a9ci`).
    RegimeTransition,
    /// E-Graph algebraic normalization & SHA-256 rewrite certificate (`A13`).
    RewriteCert,
    /// Empirical conditional entropy & information-theoretic budget floor (`A12`).
    InfoBudget,
    /// Value-of-Information witness refinement & query planning card (`fgit-witness`).
    Voi,
}

impl CardKind {
    /// All eight canonical card families in deterministic order.
    pub const ALL: [Self; 8] = [
        Self::PosteriorCore,
        Self::ConformalBudget,
        Self::EFdr,
        Self::ObstructionWitness,
        Self::RegimeTransition,
        Self::RewriteCert,
        Self::InfoBudget,
        Self::Voi,
    ];

    /// Canonical lowercase JSON wire name.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::PosteriorCore => "posterior_core",
            Self::ConformalBudget => "conformal_budget",
            Self::EFdr => "e_fdr",
            Self::ObstructionWitness => "obstruction_witness",
            Self::RegimeTransition => "regime_transition",
            Self::RewriteCert => "rewrite_cert",
            Self::InfoBudget => "info_budget",
            Self::Voi => "voi",
        }
    }

    /// Compact prefix embedded in deterministic card IDs (`gb-<tag>-<hex16>`).
    #[must_use]
    pub const fn id_tag(self) -> &'static str {
        match self {
            Self::PosteriorCore => "post",
            Self::ConformalBudget => "conf",
            Self::EFdr => "efdr",
            Self::ObstructionWitness => "obst",
            Self::RegimeTransition => "regm",
            Self::RewriteCert => "rwrt",
            Self::InfoBudget => "info",
            Self::Voi => "voi",
        }
    }

    /// Default canonical Unicode math equation template for this card family.
    #[must_use]
    pub const fn default_equation(self) -> &'static str {
        match self {
            Self::PosteriorCore => "a* = argmin_a Σ_s L(a, s) · P_ppm(s | E)",
            Self::ConformalBudget => "P(Y_{n+1} ≤ q̂_{1-α}) ≥ 1 - α; fallback if n_cal < n_min",
            Self::EFdr => "E_t = Π_{i≤t} λ_i(X_i); alarm iff max_t E_t ≥ 1/α (α ≤ 0.05)",
            Self::ObstructionWitness => "δ⁰(s) = 0 ⇔ H¹(K; F) = 0; repair minimal obstruction cut",
            Self::RegimeTransition => "S_t = max(0, S_{t-1} + Δ_t - k); fallback iff S_t ≥ h",
            Self::RewriteCert => "e_0 ≡_E e_k with cost(e_k) ≤ cost(e_0) ∧ hash(proof) = σ",
            Self::InfoBudget => "H_emp(X | C) ≤ L_wire ≤ (1 + ε)·H_emp(X | C)",
            Self::Voi => "VOI(q) = EL(a*) - Σ_o P_ppm(o)·EL(a*_o) - cost(q) ≥ 0",
        }
    }

    /// Parses a card family from its canonical slug.
    #[must_use]
    pub fn parse(raw: &str) -> Option<Self> {
        match raw {
            "posterior_core" | "posterior-core" => Some(Self::PosteriorCore),
            "conformal_budget" | "conformal-budget" => Some(Self::ConformalBudget),
            "e_fdr" | "e-fdr" => Some(Self::EFdr),
            "obstruction_witness" | "obstruction-witness" => Some(Self::ObstructionWitness),
            "regime_transition" | "regime-transition" => Some(Self::RegimeTransition),
            "rewrite_cert" | "rewrite-cert" => Some(Self::RewriteCert),
            "info_budget" | "info-budget" => Some(Self::InfoBudget),
            "voi" => Some(Self::Voi),
            _ => None,
        }
    }
}

impl fmt::Display for CardKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Typed refusal returned when constructing, validating, or replaying a [`GalaxyBrainCard`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum GalaxyBrainRefusal {
    /// Required text field was empty or exceeded [`MAX_CARD_FIELD_BYTES`].
    InvalidField {
        /// Field name.
        field: &'static str,
        /// Actionable violation detail.
        reason: &'static str,
    },
    /// `git_sha` did not match the declared SHA-1 (40 hex) or SHA-256 (64 hex) format.
    InvalidGitSha {
        /// Declared object format (`"sha1"` or `"sha256"`).
        object_format: String,
        /// Observed string length.
        observed_len: usize,
    },
    /// Card carried zero assumptions or duplicate assumptions.
    InvalidAssumptions {
        /// Actionable violation detail.
        reason: &'static str,
    },
    /// A pre-allocation ceiling (`MAX_CARD_VALUES`, `MAX_CARD_ASSUMPTIONS`, or `MAX_CARD_BYTES`)
    /// was exceeded.
    BudgetExceeded {
        /// Bounded resource name.
        field: &'static str,
        /// Hard ceiling.
        limit: usize,
        /// Observed size.
        observed: usize,
    },
    /// Recomputed canonical SHA-256 digest or ID did not match the stored commitment.
    DigestMismatch {
        /// Stored commitment digest.
        expected: String,
        /// Recomputed digest.
        actual: String,
    },
    /// Replayed card diverged from a previously logged NDJSON card ID or SHA-256.
    ReplayDivergence {
        /// Logged card ID.
        expected_id: String,
        /// Rebuilt card ID.
        actual_id: String,
    },
}

impl fmt::Display for GalaxyBrainRefusal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidField { field, reason } => {
                write!(f, "invalid card field {field}: {reason}")
            }
            Self::InvalidGitSha {
                object_format,
                observed_len,
            } => write!(
                f,
                "invalid git_sha length {observed_len} for object_format {object_format:?}"
            ),
            Self::InvalidAssumptions { reason } => write!(f, "invalid card assumptions: {reason}"),
            Self::BudgetExceeded {
                field,
                limit,
                observed,
            } => write!(
                f,
                "galaxy-brain card budget exceeded for {field}: observed {observed} > limit {limit}"
            ),
            Self::DigestMismatch { expected, actual } => {
                write!(
                    f,
                    "galaxy-brain card digest mismatch: expected {expected}, got {actual}"
                )
            }
            Self::ReplayDivergence {
                expected_id,
                actual_id,
            } => write!(
                f,
                "galaxy-brain replay divergence: expected {expected_id}, rebuilt {actual_id}"
            ),
        }
    }
}

impl std::error::Error for GalaxyBrainRefusal {}

/// Explicit Artifact Graph linkage tuple bound into every [`GalaxyBrainCard`].
#[derive(Clone, Debug, Eq, Hash, PartialEq)]
pub struct ArtifactGraphLinks {
    /// Claim identifier (e.g. `CLM-DECISION-CORE`).
    pub claim_id: String,
    /// Evidence record or run identifier.
    pub evidence_id: String,
    /// SHA-256 `policy_id` of the governing compiled loss matrix or policy rule.
    pub policy_id: String,
    /// Execution trace / request correlation identifier.
    pub trace_id: String,
    /// Lowercase hex Git commit SHA (40 hex for SHA-1, 64 hex for SHA-256).
    pub git_sha: String,
    /// Git object-format domain (`"sha1"` or `"sha256"`).
    pub object_format: String,
}

impl ArtifactGraphLinks {
    /// Constructs and validates an [`ArtifactGraphLinks`] binding.
    ///
    /// # Errors
    ///
    /// Refuses empty/whitespace/oversized identifiers, unsupported `object_format`,
    /// or `git_sha` strings whose length or hex alphabet disagrees with `object_format`.
    pub fn try_new(
        claim_id: impl Into<String>,
        evidence_id: impl Into<String>,
        policy_id: impl Into<String>,
        trace_id: impl Into<String>,
        git_sha: impl Into<String>,
        object_format: impl Into<String>,
    ) -> Result<Self, GalaxyBrainRefusal> {
        let claim_id = claim_id.into();
        let evidence_id = evidence_id.into();
        let policy_id = policy_id.into();
        let trace_id = trace_id.into();
        let git_sha = git_sha.into();
        let object_format = object_format.into();

        validate_id_token("claim_id", &claim_id)?;
        validate_id_token("evidence_id", &evidence_id)?;
        validate_id_token("policy_id", &policy_id)?;
        validate_id_token("trace_id", &trace_id)?;

        let expected_hex_len = match object_format.as_str() {
            "sha1" => 40,
            "sha256" => 64,
            _ => {
                return Err(GalaxyBrainRefusal::InvalidField {
                    field: "object_format",
                    reason: "must be \"sha1\" or \"sha256\"",
                });
            }
        };
        if git_sha.len() != expected_hex_len
            || !git_sha
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        {
            return Err(GalaxyBrainRefusal::InvalidGitSha {
                object_format,
                observed_len: git_sha.len(),
            });
        }

        Ok(Self {
            claim_id,
            evidence_id,
            policy_id,
            trace_id,
            git_sha,
            object_format,
        })
    }
}

/// Strictly integer / boolean / UTF-8 scalar carried in [`GalaxyBrainCard::values`]
/// (ZERO floating-point variants by construction).
#[derive(Clone, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub enum CardScalar {
    /// Unsigned exact integer (e.g. ppm probability, expected loss, sample count).
    Unsigned(u128),
    /// Signed exact integer (e.g. drift delta, margin difference).
    Signed(i128),
    /// Exact boolean flag.
    Bool(bool),
    /// Short canonical UTF-8 text token.
    Text(String),
}

impl CardScalar {
    fn write_json(&self, out: &mut String) {
        match self {
            Self::Unsigned(v) => {
                let _ = write!(out, "{v}");
            }
            Self::Signed(v) => {
                let _ = write!(out, "{v}");
            }
            Self::Bool(b) => out.push_str(if *b { "true" } else { "false" }),
            Self::Text(s) => write_json_str(out, s),
        }
    }

    fn display_compact(&self) -> String {
        match self {
            Self::Unsigned(v) => v.to_string(),
            Self::Signed(v) => v.to_string(),
            Self::Bool(b) => b.to_string(),
            Self::Text(s) => s.clone(),
        }
    }
}

/// Parameters for building a [`GalaxyBrainCard`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct GalaxyBrainCardSpec {
    /// Card family.
    pub card_kind: CardKind,
    /// Human-readable title.
    pub title: String,
    /// Symbolic mathematical equation (Unicode math glyphs allowed).
    pub equation: String,
    /// Substituted numeric equation for this exact decision.
    pub substituted: String,
    /// Sorted map of exact integer/bool/text values (`<= MAX_CARD_VALUES`).
    pub values: BTreeMap<String, CardScalar>,
    /// Short intuitive explanation of the decision mechanism.
    pub intuition: String,
    /// Non-empty, deduplicated explicit assumptions (`<= MAX_CARD_ASSUMPTIONS`).
    pub assumptions: Vec<String>,
    /// Actionable counterfactual stating what flips the decision.
    pub counterfactual: String,
    /// Artifact Graph linkage tuple.
    pub evidence_links: ArtifactGraphLinks,
}

/// Versioned, SHA-256-committed Galaxy-Brain Transparency Card.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct GalaxyBrainCard {
    /// Schema version (`1`).
    pub schema_version: u16,
    /// Deterministic card ID (`gb-<kind_tag>-<first16hex_of_card_sha256>`).
    pub id: String,
    /// Canonical SHA-256 hex digest over all semantic card fields.
    pub card_sha256: String,
    /// Card family.
    pub card_kind: CardKind,
    /// Human-readable title.
    pub title: String,
    /// Symbolic equation.
    pub equation: String,
    /// Substituted numeric equation.
    pub substituted: String,
    /// Sorted key/value numeric & text terms.
    pub values: BTreeMap<String, CardScalar>,
    /// Intuitive explanation.
    pub intuition: String,
    /// Explicit assumptions.
    pub assumptions: Vec<String>,
    /// Counterfactual flip description.
    pub counterfactual: String,
    /// Artifact Graph links.
    pub evidence_links: ArtifactGraphLinks,
}

impl GalaxyBrainCard {
    /// Validates bounds, computes canonical SHA-256 commitment and ID, and enforces
    /// the [`MAX_CARD_BYTES`] serialized size cap.
    ///
    /// # Errors
    ///
    /// Returns [`GalaxyBrainRefusal`] if any field is empty, invalid, duplicated,
    /// or exceeds its pre-allocation budget.
    pub fn build(spec: GalaxyBrainCardSpec) -> Result<Self, GalaxyBrainRefusal> {
        validate_prose_field("title", &spec.title)?;
        validate_prose_field("equation", &spec.equation)?;
        validate_prose_field("substituted", &spec.substituted)?;
        validate_prose_field("intuition", &spec.intuition)?;
        validate_prose_field("counterfactual", &spec.counterfactual)?;

        if spec.values.len() > MAX_CARD_VALUES {
            return Err(GalaxyBrainRefusal::BudgetExceeded {
                field: "values",
                limit: MAX_CARD_VALUES,
                observed: spec.values.len(),
            });
        }
        for (k, v) in &spec.values {
            validate_id_token("values.key", k)?;
            if let CardScalar::Text(text) = v {
                if text.len() > MAX_CARD_FIELD_BYTES {
                    return Err(GalaxyBrainRefusal::BudgetExceeded {
                        field: "values.text",
                        limit: MAX_CARD_FIELD_BYTES,
                        observed: text.len(),
                    });
                }
            }
        }

        if spec.assumptions.is_empty() {
            return Err(GalaxyBrainRefusal::InvalidAssumptions {
                reason: "at least one explicit assumption is required",
            });
        }
        if spec.assumptions.len() > MAX_CARD_ASSUMPTIONS {
            return Err(GalaxyBrainRefusal::BudgetExceeded {
                field: "assumptions",
                limit: MAX_CARD_ASSUMPTIONS,
                observed: spec.assumptions.len(),
            });
        }
        let mut seen_assumptions = BTreeSet::new();
        for assumption in &spec.assumptions {
            validate_prose_field("assumption", assumption)?;
            if !seen_assumptions.insert(assumption.as_str()) {
                return Err(GalaxyBrainRefusal::InvalidAssumptions {
                    reason: "duplicate assumption entry",
                });
            }
        }

        let card_sha256 = compute_card_sha256(
            GALAXY_BRAIN_SCHEMA_VERSION,
            spec.card_kind,
            &spec.title,
            &spec.equation,
            &spec.substituted,
            &spec.values,
            &spec.intuition,
            &spec.assumptions,
            &spec.counterfactual,
            &spec.evidence_links,
        );
        let id = format!("gb-{}-{}", spec.card_kind.id_tag(), &card_sha256[..16]);

        let card = Self {
            schema_version: GALAXY_BRAIN_SCHEMA_VERSION,
            id,
            card_sha256,
            card_kind: spec.card_kind,
            title: spec.title,
            equation: spec.equation,
            substituted: spec.substituted,
            values: spec.values,
            intuition: spec.intuition,
            assumptions: spec.assumptions,
            counterfactual: spec.counterfactual,
            evidence_links: spec.evidence_links,
        };

        let json_len = card.to_canonical_json().len();
        if json_len > MAX_CARD_BYTES {
            return Err(GalaxyBrainRefusal::BudgetExceeded {
                field: "card_bytes",
                limit: MAX_CARD_BYTES,
                observed: json_len,
            });
        }
        Ok(card)
    }

    /// Builds a signed [`GalaxyBrainCard`] directly from a [`DecisionOutcome`]
    /// produced by [`CompiledLossMatrix::evaluate`].
    ///
    /// # Errors
    ///
    /// Returns [`GalaxyBrainRefusal`] if links or extra assumptions violate card bounds.
    pub fn from_decision_outcome(
        card_kind: CardKind,
        outcome: &DecisionOutcome,
        posterior_ppm: &[u64],
        links: ArtifactGraphLinks,
        extra_assumptions: &[&str],
    ) -> Result<Self, GalaxyBrainRefusal> {
        let matrix: &CompiledLossMatrix = compiled_matrix(outcome.domain);
        let mut values = BTreeMap::new();
        values.insert(
            "domain".to_owned(),
            CardScalar::Text(outcome.domain.slug().to_owned()),
        );
        values.insert(
            "decision".to_owned(),
            CardScalar::Text(outcome.action_name.to_owned()),
        );
        values.insert(
            "decision_index".to_owned(),
            CardScalar::Unsigned(outcome.action_index as u128),
        );
        values.insert(
            "fallback_triggered".to_owned(),
            CardScalar::Bool(outcome.fallback_triggered),
        );
        values.insert(
            "margin_ppm".to_owned(),
            CardScalar::Unsigned(outcome.margin_ppm),
        );
        if let Some(reason) = outcome.fallback_reason {
            values.insert(
                "fallback_reason".to_owned(),
                CardScalar::Text(reason.code().to_owned()),
            );
        }
        if let Some(runner_up) = outcome.runner_up_action_name {
            values.insert(
                "runner_up".to_owned(),
                CardScalar::Text(runner_up.to_owned()),
            );
        }
        for (idx, state_name) in matrix.state_names.iter().enumerate() {
            if let Some(&p) = posterior_ppm.get(idx) {
                values.insert(
                    format!("posterior_ppm.{state_name}"),
                    CardScalar::Unsigned(u128::from(p)),
                );
            }
        }
        for (idx, el) in outcome.expected_losses_ppm.iter().enumerate() {
            if let Some(action_name) = matrix.action_names.get(idx) {
                values.insert(
                    format!("expected_loss_ppm.{action_name}"),
                    CardScalar::Unsigned(*el),
                );
            }
        }
        match &outcome.counterfactual {
            CounterfactualFlip::PosteriorShift {
                from_state_name,
                to_state_name,
                shift_ppm,
                target_action_name,
                ..
            } => {
                values.insert(
                    "counterfactual_shift_ppm".to_owned(),
                    CardScalar::Unsigned(u128::from(*shift_ppm)),
                );
                values.insert(
                    "counterfactual_from_state".to_owned(),
                    CardScalar::Text((*from_state_name).to_owned()),
                );
                values.insert(
                    "counterfactual_to_state".to_owned(),
                    CardScalar::Text((*to_state_name).to_owned()),
                );
                values.insert(
                    "counterfactual_target_action".to_owned(),
                    CardScalar::Text((*target_action_name).to_owned()),
                );
            }
            CounterfactualFlip::ClearFallback {
                recovery_state_name,
                recovery_action_name,
                ..
            } => {
                values.insert(
                    "counterfactual_recovery_state".to_owned(),
                    CardScalar::Text((*recovery_state_name).to_owned()),
                );
                values.insert(
                    "counterfactual_recovery_action".to_owned(),
                    CardScalar::Text((*recovery_action_name).to_owned()),
                );
            }
        }

        let mut assumptions = vec![
            "integer_only_ppm_arithmetic_zero_floating_point".to_owned(),
            "advisory_decision_never_widens_authorization_or_canonical_state".to_owned(),
            "proof_obligation_1_fail_closed_conservative_fallback".to_owned(),
        ];
        for extra in extra_assumptions {
            if !assumptions.iter().any(|existing| existing == extra) {
                assumptions.push((*extra).to_owned());
            }
        }

        Self::build(GalaxyBrainCardSpec {
            card_kind,
            title: format!("{} ({})", matrix.title, card_kind.as_str()),
            equation: card_kind.default_equation().to_owned(),
            substituted: outcome.substituted_summary(matrix),
            values,
            intuition: matrix.intuition.to_owned(),
            assumptions,
            counterfactual: outcome.counterfactual.describe(outcome.action_name),
            evidence_links: links,
        })
    }

    /// Recomputes canonical SHA-256 digest and ID, refusing any 1-byte tamper.
    ///
    /// # Errors
    ///
    /// Returns [`GalaxyBrainRefusal::DigestMismatch`] on any discrepancy.
    pub fn verify_digest(&self) -> Result<(), GalaxyBrainRefusal> {
        let actual = compute_card_sha256(
            self.schema_version,
            self.card_kind,
            &self.title,
            &self.equation,
            &self.substituted,
            &self.values,
            &self.intuition,
            &self.assumptions,
            &self.counterfactual,
            &self.evidence_links,
        );
        if actual != self.card_sha256 {
            return Err(GalaxyBrainRefusal::DigestMismatch {
                expected: self.card_sha256.clone(),
                actual,
            });
        }
        let expected_id = format!("gb-{}-{}", self.card_kind.id_tag(), &actual[..16]);
        if self.id != expected_id {
            return Err(GalaxyBrainRefusal::DigestMismatch {
                expected: expected_id,
                actual: self.id.clone(),
            });
        }
        Ok(())
    }

    /// Verifies that a card rebuilt from logged NDJSON evidence matches a previously
    /// recorded `(card_id, card_sha256)` pair bit-for-bit.
    ///
    /// # Errors
    ///
    /// Returns [`GalaxyBrainRefusal::DigestMismatch`] or
    /// [`GalaxyBrainRefusal::ReplayDivergence`].
    pub fn verify_replay_match(
        recorded_id: &str,
        recorded_sha256: &str,
        rebuilt: &Self,
    ) -> Result<(), GalaxyBrainRefusal> {
        rebuilt.verify_digest()?;
        if rebuilt.card_sha256 != recorded_sha256 {
            return Err(GalaxyBrainRefusal::DigestMismatch {
                expected: recorded_sha256.to_owned(),
                actual: rebuilt.card_sha256.clone(),
            });
        }
        if rebuilt.id != recorded_id {
            return Err(GalaxyBrainRefusal::ReplayDivergence {
                expected_id: recorded_id.to_owned(),
                actual_id: rebuilt.id.clone(),
            });
        }
        Ok(())
    }

    /// Emits deterministic canonical JSON with sorted keys and zero floating-point literals.
    #[must_use]
    pub fn to_canonical_json(&self) -> String {
        let mut out = String::with_capacity(1024);
        out.push('{');
        out.push_str("\"assumptions\":[");
        for (idx, a) in self.assumptions.iter().enumerate() {
            if idx > 0 {
                out.push(',');
            }
            write_json_str(&mut out, a);
        }
        out.push_str("],\"card_kind\":");
        write_json_str(&mut out, self.card_kind.as_str());
        out.push_str(",\"card_sha256\":");
        write_json_str(&mut out, &self.card_sha256);
        out.push_str(",\"counterfactual\":");
        write_json_str(&mut out, &self.counterfactual);
        out.push_str(",\"equation\":");
        write_json_str(&mut out, &self.equation);
        out.push_str(",\"evidence_links\":{");
        out.push_str("\"claim_id\":");
        write_json_str(&mut out, &self.evidence_links.claim_id);
        out.push_str(",\"evidence_id\":");
        write_json_str(&mut out, &self.evidence_links.evidence_id);
        out.push_str(",\"git_sha\":");
        write_json_str(&mut out, &self.evidence_links.git_sha);
        out.push_str(",\"object_format\":");
        write_json_str(&mut out, &self.evidence_links.object_format);
        out.push_str(",\"policy_id\":");
        write_json_str(&mut out, &self.evidence_links.policy_id);
        out.push_str(",\"trace_id\":");
        write_json_str(&mut out, &self.evidence_links.trace_id);
        out.push_str("},\"id\":");
        write_json_str(&mut out, &self.id);
        out.push_str(",\"intuition\":");
        write_json_str(&mut out, &self.intuition);
        out.push_str(",\"schema_version\":");
        let _ = write!(out, "{}", self.schema_version);
        out.push_str(",\"substituted\":");
        write_json_str(&mut out, &self.substituted);
        out.push_str(",\"title\":");
        write_json_str(&mut out, &self.title);
        out.push_str(",\"values\":{");
        for (idx, (k, v)) in self.values.iter().enumerate() {
            if idx > 0 {
                out.push(',');
            }
            write_json_str(&mut out, k);
            out.push(':');
            v.write_json(&mut out);
        }
        out.push_str("}}");
        out
    }

    /// Renders a clean, self-contained Unicode box-drawing terminal transparency card
    /// using standard Unicode math symbols (`Σ Π α β λ ≤ ≥`) with zero LaTeX dependency.
    #[must_use]
    pub fn render_unicode_box(&self) -> String {
        let mut lines = Vec::with_capacity(24);
        lines.push(format!(
            "Card ID      : {} [{}]",
            self.id,
            self.card_kind.as_str()
        ));
        lines.push(format!("Title        : {}", self.title));
        lines.push(format!("Equation     : {}", self.equation));
        lines.push(format!("Substituted  : {}", self.substituted));
        lines.push(format!("Intuition    : {}", self.intuition));
        lines.push(format!("Counterfact. : {}", self.counterfactual));
        lines.push(format!("Assumptions  : {}", self.assumptions.join("; ")));
        lines.push(format!(
            "ArtifactGraph: claim={} evidence={} policy={} trace={} git={} ({})",
            self.evidence_links.claim_id,
            self.evidence_links.evidence_id,
            &self.evidence_links.policy_id[..self.evidence_links.policy_id.len().min(16)],
            self.evidence_links.trace_id,
            &self.evidence_links.git_sha[..self.evidence_links.git_sha.len().min(12)],
            self.evidence_links.object_format,
        ));
        if !self.values.is_empty() {
            let mut kv_preview = String::new();
            for (idx, (k, v)) in self.values.iter().enumerate() {
                if idx > 0 {
                    kv_preview.push_str(", ");
                }
                let _ = write!(kv_preview, "{k}={}", v.display_compact());
            }
            lines.push(format!("Values       : {kv_preview}"));
        }

        let inner_width = lines
            .iter()
            .map(|l| l.chars().count())
            .max()
            .unwrap_or(60)
            .clamp(60, 120);
        let border = "─".repeat(inner_width + 2);
        let mut out = String::with_capacity(lines.len() * (inner_width + 8));
        let _ = writeln!(out, "╭{border}╮");
        for line in lines {
            for chunk in wrap_chars(&line, inner_width) {
                let pad = inner_width.saturating_sub(chunk.chars().count());
                let _ = writeln!(out, "│ {chunk}{} │", " ".repeat(pad));
            }
        }
        let _ = writeln!(out, "╰{border}╯");
        out
    }
}

fn wrap_chars(text: &str, width: usize) -> Vec<String> {
    if text.chars().count() <= width {
        return vec![text.to_owned()];
    }
    let mut chunks = Vec::new();
    let mut cur = String::new();
    let mut count = 0usize;
    for ch in text.chars() {
        cur.push(ch);
        count += 1;
        if count == width {
            chunks.push(cur);
            cur = String::new();
            count = 0;
        }
    }
    if !cur.is_empty() {
        chunks.push(cur);
    }
    chunks
}

fn compute_card_sha256(
    schema_version: u16,
    card_kind: CardKind,
    title: &str,
    equation: &str,
    substituted: &str,
    values: &BTreeMap<String, CardScalar>,
    intuition: &str,
    assumptions: &[String],
    counterfactual: &str,
    links: &ArtifactGraphLinks,
) -> String {
    let mut buf = Vec::with_capacity(1024);
    buf.extend_from_slice(b"frankengit/galaxy-brain-card/v1\0");
    buf.extend_from_slice(&schema_version.to_be_bytes());
    push_len_str(&mut buf, card_kind.as_str());
    push_len_str(&mut buf, title);
    push_len_str(&mut buf, equation);
    push_len_str(&mut buf, substituted);
    push_len_str(&mut buf, intuition);
    push_len_str(&mut buf, counterfactual);
    push_len_str(&mut buf, &links.claim_id);
    push_len_str(&mut buf, &links.evidence_id);
    push_len_str(&mut buf, &links.policy_id);
    push_len_str(&mut buf, &links.trace_id);
    push_len_str(&mut buf, &links.git_sha);
    push_len_str(&mut buf, &links.object_format);
    buf.extend_from_slice(&(assumptions.len() as u32).to_be_bytes());
    for a in assumptions {
        push_len_str(&mut buf, a);
    }
    buf.extend_from_slice(&(values.len() as u32).to_be_bytes());
    for (k, v) in values {
        push_len_str(&mut buf, k);
        match v {
            CardScalar::Unsigned(n) => {
                buf.push(0);
                buf.extend_from_slice(&n.to_be_bytes());
            }
            CardScalar::Signed(n) => {
                buf.push(1);
                buf.extend_from_slice(&n.to_be_bytes());
            }
            CardScalar::Bool(b) => {
                buf.push(2);
                buf.push(u8::from(*b));
            }
            CardScalar::Text(s) => {
                buf.push(3);
                push_len_str(&mut buf, s);
            }
        }
    }
    let digest = sha256_digest(&buf);
    let mut hex = String::with_capacity(64);
    for b in digest {
        let _ = write!(hex, "{b:02x}");
    }
    hex
}

fn push_len_str(buf: &mut Vec<u8>, s: &str) {
    buf.extend_from_slice(&(s.len() as u32).to_be_bytes());
    buf.extend_from_slice(s.as_bytes());
}

fn validate_id_token(field: &'static str, value: &str) -> Result<(), GalaxyBrainRefusal> {
    if value.is_empty() {
        return Err(GalaxyBrainRefusal::InvalidField {
            field,
            reason: "must not be empty",
        });
    }
    if value.len() > MAX_CARD_FIELD_BYTES {
        return Err(GalaxyBrainRefusal::BudgetExceeded {
            field,
            limit: MAX_CARD_FIELD_BYTES,
            observed: value.len(),
        });
    }
    if !value.bytes().all(|b| b.is_ascii_graphic()) {
        return Err(GalaxyBrainRefusal::InvalidField {
            field,
            reason: "must contain only printable ASCII without whitespace",
        });
    }
    Ok(())
}

fn validate_prose_field(field: &'static str, value: &str) -> Result<(), GalaxyBrainRefusal> {
    if value.trim().is_empty() {
        return Err(GalaxyBrainRefusal::InvalidField {
            field,
            reason: "must not be empty or whitespace-only",
        });
    }
    if value.len() > MAX_CARD_FIELD_BYTES {
        return Err(GalaxyBrainRefusal::BudgetExceeded {
            field,
            limit: MAX_CARD_FIELD_BYTES,
            observed: value.len(),
        });
    }
    if value.bytes().any(|b| b < 0x20 && b != b'\n' && b != b'\t') {
        return Err(GalaxyBrainRefusal::InvalidField {
            field,
            reason: "contains disallowed ASCII control characters",
        });
    }
    Ok(())
}

fn write_json_str(out: &mut String, s: &str) {
    out.push('"');
    for ch in s.chars() {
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
}

#[cfg(test)]
mod tests {
    use super::*;
    use fgit_statistics::decision_core::{DecisionDomain, DecisionInput, PPM_SCALE};

    const SHA1_HEAD: &str = "0123456789abcdef0123456789abcdef01234567";
    const SHA256_HEAD: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

    #[test]
    fn all_eight_card_kinds_build_verify_render_and_flip_in_sha1_and_sha256() {
        let formats = [("sha1", SHA1_HEAD), ("sha256", SHA256_HEAD)];
        for (fmt, head_sha) in formats {
            for (idx, kind) in CardKind::ALL.iter().copied().enumerate() {
                let domain = DecisionDomain::ALL[idx % DecisionDomain::ALL.len()];
                let matrix = compiled_matrix(domain);
                let mut post = vec![0u64; matrix.state_count()];
                post[0] = PPM_SCALE;

                let outcome = matrix.evaluate(DecisionInput::calibrated(&post, 40, 10));
                assert!(!outcome.fallback_triggered);

                let links = ArtifactGraphLinks::try_new(
                    format!("CLM-GB-{idx:02}"),
                    format!("ev-{fmt}-{idx:02}"),
                    outcome.policy_id_hex(),
                    format!("trace-{fmt}-{idx:02}"),
                    head_sha,
                    fmt,
                )
                .expect("valid ArtifactGraphLinks");

                let card = GalaxyBrainCard::from_decision_outcome(
                    kind,
                    &outcome,
                    &post,
                    links.clone(),
                    &[],
                )
                .expect("build card");
                card.verify_digest().expect("digest self-verifies");
                assert!(card.id.starts_with(&format!("gb-{}-", kind.id_tag())));

                // Reproducibility check from logged evidence
                let rebuilt = GalaxyBrainCard::from_decision_outcome(
                    kind,
                    &outcome,
                    &post,
                    links.clone(),
                    &[],
                )
                .expect("rebuild card");
                GalaxyBrainCard::verify_replay_match(&card.id, &card.card_sha256, &rebuilt)
                    .expect("replay must be bit-identical");

                // Canonical JSON + Unicode box checks
                let json = card.to_canonical_json();
                assert!(json.len() <= MAX_CARD_BYTES);
                assert!(json.contains(&format!("\"card_kind\":\"{}\"", kind.as_str())));
                assert!(json.contains(&format!("\"git_sha\":\"{head_sha}\"")));
                assert!(json.contains(&format!("\"object_format\":\"{fmt}\"")));

                let rendered = card.render_unicode_box();
                assert!(rendered.contains('╭') && rendered.contains('╰'));
                assert!(rendered.contains(&card.id));
                assert!(rendered.contains("Counterfact."));
                assert!(rendered.contains("ArtifactGraph"));

                // Counterfactual flip property holds for EVERY card kind!
                let perturbed = outcome
                    .counterfactual
                    .apply_to_posterior(&post)
                    .expect("apply counterfactual shift");
                let flipped = matrix.evaluate(DecisionInput::calibrated(&perturbed, 40, 10));
                assert_ne!(
                    flipped.action_index, outcome.action_index,
                    "card kind {kind} ({fmt}) counterfactual did not flip action"
                );
                let flipped_card =
                    GalaxyBrainCard::from_decision_outcome(kind, &flipped, &perturbed, links, &[])
                        .expect("build flipped card");
                assert_ne!(flipped_card.card_sha256, card.card_sha256);
                assert_ne!(flipped_card.id, card.id);
            }
        }
    }

    #[test]
    fn tamper_and_replay_divergence_fail_closed() {
        let matrix = compiled_matrix(DecisionDomain::PolicyDelivery);
        let post = [PPM_SCALE, 0, 0];
        let outcome = matrix.evaluate(DecisionInput::calibrated(&post, 20, 10));
        let links = ArtifactGraphLinks::try_new(
            "CLM-TAMPER",
            "ev-tamper",
            outcome.policy_id_hex(),
            "trace-tamper",
            SHA1_HEAD,
            "sha1",
        )
        .expect("links");
        let mut card =
            GalaxyBrainCard::from_decision_outcome(CardKind::EFdr, &outcome, &post, links, &[])
                .expect("card");
        let orig_id = card.id.clone();
        let orig_sha = card.card_sha256.clone();

        // 1-byte tamper in counterfactual MUST fail verify_digest!
        card.counterfactual.push('!');
        assert!(matches!(
            card.verify_digest(),
            Err(GalaxyBrainRefusal::DigestMismatch { .. })
        ));

        // Wrong recorded ID fails verify_replay_match!
        let clean = GalaxyBrainCard::from_decision_outcome(
            CardKind::EFdr,
            &outcome,
            &post,
            card.evidence_links.clone(),
            &[],
        )
        .expect("clean");
        assert!(matches!(
            GalaxyBrainCard::verify_replay_match("gb-efdr-0000000000000000", &orig_sha, &clean),
            Err(GalaxyBrainRefusal::ReplayDivergence { .. })
        ));
        GalaxyBrainCard::verify_replay_match(&orig_id, &orig_sha, &clean).expect("clean replay");
    }

    #[test]
    fn rejects_invalid_git_sha_and_preallocation_caps() {
        // SHA-256 length under sha1 format -> refused
        assert!(matches!(
            ArtifactGraphLinks::try_new("C", "E", "P", "T", SHA256_HEAD, "sha1"),
            Err(GalaxyBrainRefusal::InvalidGitSha { .. })
        ));
        // SHA-1 length under sha256 format -> refused
        assert!(matches!(
            ArtifactGraphLinks::try_new("C", "E", "P", "T", SHA1_HEAD, "sha256"),
            Err(GalaxyBrainRefusal::InvalidGitSha { .. })
        ));

        let links = ArtifactGraphLinks::try_new("C", "E", "P", "T", SHA256_HEAD, "sha256")
            .expect("valid sha256 links");

        // > MAX_CARD_VALUES -> BudgetExceeded
        let mut too_many = BTreeMap::new();
        for i in 0..=MAX_CARD_VALUES {
            too_many.insert(format!("k{i:03}"), CardScalar::Unsigned(i as u128));
        }
        assert!(matches!(
            GalaxyBrainCard::build(GalaxyBrainCardSpec {
                card_kind: CardKind::PosteriorCore,
                title: "Cap test".to_owned(),
                equation: "a* = argmin".to_owned(),
                substituted: "EL=0".to_owned(),
                values: too_many,
                intuition: "Bounded".to_owned(),
                assumptions: vec!["integer_only".to_owned()],
                counterfactual: "flip".to_owned(),
                evidence_links: links.clone(),
            }),
            Err(GalaxyBrainRefusal::BudgetExceeded {
                field: "values",
                ..
            })
        ));

        // Empty assumptions -> refused
        assert!(matches!(
            GalaxyBrainCard::build(GalaxyBrainCardSpec {
                card_kind: CardKind::Voi,
                title: "Empty assumptions".to_owned(),
                equation: "VOI >= 0".to_owned(),
                substituted: "VOI=1".to_owned(),
                values: BTreeMap::new(),
                intuition: "Test".to_owned(),
                assumptions: Vec::new(),
                counterfactual: "flip".to_owned(),
                evidence_links: links,
            }),
            Err(GalaxyBrainRefusal::InvalidAssumptions { .. })
        ));
    }

    #[test]
    fn static_zero_float_guard_in_galaxy_brain_source() {
        let src = include_str!("galaxy_brain.rs");
        let code = src.split("#[cfg(test)]").next().unwrap_or(src);
        let forbidden_tokens = [concat!("f", "32"), concat!("f", "64")];
        for (line_no, raw) in code.lines().enumerate() {
            let trimmed = raw.trim();
            if trimmed.starts_with("//") {
                continue;
            }
            for forbidden in forbidden_tokens {
                assert!(
                    !trimmed.contains(forbidden),
                    "forbidden float token {forbidden} at galaxy_brain.rs:{}: {trimmed}",
                    line_no + 1
                );
            }
        }
    }
}
