#![forbid(unsafe_code)]
//! Integer-only `CVaR_0.99` + Posterior-Centered 1-Wasserstein DRO benchmark
//! tail-budget gate (`frankengit-7mfqd`, `L2` layer).
//!
//! Consumes `fgit_statistics::tail_budget` (ZERO floating-point operations)
//! and wraps each decision in a deterministic JSON receipt + canonical
//! `StatisticalEvidenceBody` SHA-256 commitment + `GalaxyBrainCard`
//! (`CardKind::ConformalBudget`).

use std::collections::BTreeMap;

use fgit_evidence::galaxy_brain::{
    ArtifactGraphLinks, CardKind, CardScalar, GalaxyBrainCard, GalaxyBrainCardSpec,
};
use fgit_statistics::tail_budget::{
    PosteriorRadiusSpec, TailBudgetConfig, TailBudgetEvaluation, TailBudgetRefusal,
    TailEvidenceIdentity, TailGateMode, evaluate_tail_budget,
};
use fgit_types::AsciiSlug;

use crate::BenchmarkRefusal;

/// Identity metadata attached to a benchmark tail-budget gate evaluation.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TailGateMetadata {
    /// Population label (ASCII slug, e.g. `clone-tail-sha256`).
    pub population: String,
    /// Selection policy label (ASCII slug, e.g. `live-trace`).
    pub selection: String,
    /// Claim identifier bound into the Galaxy-Brain card.
    pub claim_id: String,
    /// Evidence identifier bound into the Galaxy-Brain card.
    pub evidence_id: String,
    /// Trace identifier bound into the Galaxy-Brain card.
    pub trace_id: String,
    /// Candidate commit SHA (`40` lowercase hex for `sha1`, `64` for `sha256`).
    pub git_sha: String,
    /// Object format domain (`"sha1"` or `"sha256"`).
    pub object_format: String,
    /// Toolchain/host implementation fingerprint.
    pub toolchain_fingerprint: String,
}

/// Complete receipt returned by [`evaluate_benchmark_tail_gate`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BenchmarkTailGateReceipt {
    /// Core `fgit-statistics` evaluation (`TailRiskCard` + `StatisticalEvidenceBody`).
    pub evaluation: TailBudgetEvaluation,
    /// SHA-256-committed Galaxy-Brain card (`CardKind::ConformalBudget`).
    pub galaxy_brain_card: GalaxyBrainCard,
    /// Object format domain (`"sha1"` or `"sha256"`).
    pub object_format: String,
}

impl BenchmarkTailGateReceipt {
    /// Exit code (`0` = admitted / fallback admitted, `1` = fail-closed refusal).
    #[must_use]
    pub const fn exit_code(&self) -> u8 {
        self.evaluation.card.verdict.exit_code()
    }

    /// Deterministic single-line JSON report suitable for CI receipts and NDJSON logs.
    #[must_use]
    pub fn to_json(&self) -> String {
        format!(
            "{{\"schema\":\"frankengit.benchmark.tail_budget_gate.v1\",\"object_format\":\"{}\",\"verdict\":\"{}\",\"admitted\":{},\"exit_code\":{},\"evidence_sha256\":\"{}\",\"galaxy_brain_card_id\":\"{}\",\"galaxy_brain_card_sha256\":\"{}\",\"tail_risk_card\":{}}}",
            self.object_format,
            self.evaluation.card.verdict.as_str(),
            self.evaluation.card.verdict.is_admitted(),
            self.exit_code(),
            self.evaluation.evidence_sha256,
            self.galaxy_brain_card.id,
            self.galaxy_brain_card.card_sha256,
            self.evaluation.card.to_json(),
        )
    }
}

fn map_tail_refusal(err: TailBudgetRefusal) -> BenchmarkRefusal {
    BenchmarkRefusal::InvalidMetric {
        field: "tail_budget_gate",
        detail: format!("{err:?}"),
    }
}

/// Evaluates an arrival-ordered integer microsecond trace against the
/// `CVaR_α` + 1-Wasserstein DRO tail budget gate and mints a SHA-256-committed
/// receipt and `GalaxyBrainCard`.
///
/// # Errors
///
/// Returns [`BenchmarkRefusal`] on invalid config, empty samples, invalid
/// metadata slugs/SHAs, or card build refusal.
pub fn evaluate_benchmark_tail_gate(
    samples_us: &[u64],
    config: TailBudgetConfig,
    radius_spec: PosteriorRadiusSpec,
    meta: &TailGateMetadata,
) -> Result<BenchmarkTailGateReceipt, BenchmarkRefusal> {
    if meta.object_format != "sha1" && meta.object_format != "sha256" {
        return Err(BenchmarkRefusal::InvalidMetric {
            field: "object_format",
            detail: format!("expected sha1 or sha256, got {}", meta.object_format),
        });
    }
    let expected_sha_len = if meta.object_format == "sha1" { 40 } else { 64 };
    if meta.git_sha.len() != expected_sha_len
        || !meta
            .git_sha
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        return Err(BenchmarkRefusal::InvalidMetric {
            field: "git_sha",
            detail: format!(
                "expected {expected_sha_len} lowercase hex chars for {}",
                meta.object_format
            ),
        });
    }

    let population = AsciiSlug::try_new("population", meta.population.as_bytes()).map_err(|e| {
        BenchmarkRefusal::InvalidMetric {
            field: "population",
            detail: format!("{e:?}"),
        }
    })?;
    let selection = AsciiSlug::try_new("selection", meta.selection.as_bytes()).map_err(|e| {
        BenchmarkRefusal::InvalidMetric {
            field: "selection",
            detail: format!("{e:?}"),
        }
    })?;
    let identity = TailEvidenceIdentity::new(
        population,
        selection,
        format!("{}:{}", meta.toolchain_fingerprint, meta.object_format),
    );

    let evaluation = evaluate_tail_budget(samples_us, config, radius_spec, &identity)
        .map_err(map_tail_refusal)?;
    let card = &evaluation.card;

    let mut values = BTreeMap::new();
    values.insert(
        "alpha_ppm".to_owned(),
        CardScalar::Unsigned(u128::from(card.alpha_ppm)),
    );
    values.insert(
        "cvar_99_us".to_owned(),
        CardScalar::Unsigned(u128::from(card.cvar_99_us)),
    );
    values.insert(
        "cvar_dro_us".to_owned(),
        CardScalar::Unsigned(u128::from(card.cvar_dro_us)),
    );
    values.insert(
        "dro_penalty_us".to_owned(),
        CardScalar::Unsigned(u128::from(card.dro_penalty_us)),
    );
    values.insert(
        "evidence_sha256".to_owned(),
        CardScalar::Text(evaluation.evidence_sha256.clone()),
    );
    values.insert(
        "fallback_reason".to_owned(),
        CardScalar::Text(card.fallback_reason.as_str().to_owned()),
    );
    values.insert(
        "gated_metric_us".to_owned(),
        CardScalar::Unsigned(u128::from(card.gated_metric_us)),
    );
    values.insert(
        "mode".to_owned(),
        CardScalar::Text(card.mode.as_str().to_owned()),
    );
    values.insert(
        "p50_us".to_owned(),
        CardScalar::Unsigned(u128::from(card.p50_us)),
    );
    values.insert(
        "p95_us".to_owned(),
        CardScalar::Unsigned(u128::from(card.p95_us)),
    );
    values.insert(
        "p99_us".to_owned(),
        CardScalar::Unsigned(u128::from(card.p99_us)),
    );
    values.insert(
        "sample_count".to_owned(),
        CardScalar::Unsigned(card.sample_count as u128),
    );
    values.insert(
        "tail_budget_us".to_owned(),
        CardScalar::Unsigned(u128::from(card.tail_budget_us)),
    );
    values.insert(
        "verdict".to_owned(),
        CardScalar::Text(card.verdict.as_str().to_owned()),
    );
    values.insert(
        "wasserstein_radius_us".to_owned(),
        CardScalar::Unsigned(u128::from(card.wasserstein_radius_us)),
    );

    let policy_id = fgit_crypto::sha256_digest(
        format!(
            "cvar-dro-tail-gate-v1:alpha={}:budget={}:min_n={}:mode={}",
            card.alpha_ppm,
            card.tail_budget_us,
            config.min_samples,
            card.mode.as_str(),
        )
        .as_bytes(),
    );
    let mut policy_hex = String::with_capacity(64);
    for b in policy_id {
        use std::fmt::Write as _;
        let _ = write!(&mut policy_hex, "{b:02x}");
    }

    let evidence_links = ArtifactGraphLinks::try_new(
        &meta.claim_id,
        &meta.evidence_id,
        policy_hex,
        &meta.trace_id,
        &meta.git_sha,
        &meta.object_format,
    )
    .map_err(|e| BenchmarkRefusal::InvalidMetric {
        field: "evidence_links",
        detail: format!("{e:?}"),
    })?;

    let counterfactual = if card.mode == TailGateMode::CvarDro {
        format!(
            "Under --tail-gate fixed-p99 rollback, p99={} us vs budget {} us.",
            card.p99_us, card.tail_budget_us
        )
    } else {
        format!(
            "Under cvar-dro default, CVaR_dro={} us vs budget {} us.",
            card.cvar_dro_us, card.tail_budget_us
        )
    };

    let spec = GalaxyBrainCardSpec {
        card_kind: CardKind::ConformalBudget,
        title: "Integer CVaR_0.99 & Posterior-Centered 1-Wasserstein DRO Tail-Budget Gate"
            .to_owned(),
        equation: card.equation.clone(),
        substituted: card.substituted.clone(),
        values,
        intuition: "Rockafellar-Uryasev integer CVaR_alpha bounds expected latency across the worst (1-alpha) tail fraction, hardened by a posterior-centered 1-Wasserstein DRO ball radius annealed by sample support; insufficient support or calibration drift falls back deterministically to max_observed + epsilon.".to_owned(),
        assumptions: vec![
            "exact integer microsecond latencies with zero floating-point operations".to_owned(),
            "posterior-centered 1-Wasserstein ball B_eps(P_hat) with annealed calibration radius".to_owned(),
            "conservative max_observed + eps fallback when n < n_min or calibration drift occurs".to_owned(),
        ],
        counterfactual,
        evidence_links,
    };

    let galaxy_brain_card =
        GalaxyBrainCard::build(spec).map_err(|e| BenchmarkRefusal::InvalidMetric {
            field: "galaxy_brain_card",
            detail: format!("{e:?}"),
        })?;
    galaxy_brain_card
        .verify_digest()
        .map_err(|e| BenchmarkRefusal::InvalidMetric {
            field: "galaxy_brain_card",
            detail: format!("{e:?}"),
        })?;

    Ok(BenchmarkTailGateReceipt {
        evaluation,
        galaxy_brain_card,
        object_format: meta.object_format.clone(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn benchmark_tail_gate_refuses_planted_one_percent_cliff_in_sha1_and_sha256() {
        let mut spike = vec![10_000_u64; 99];
        spike.push(8_000_000);
        for (fmt, sha) in [("sha1", "a".repeat(40)), ("sha256", "b".repeat(64))] {
            let meta = TailGateMetadata {
                population: format!("bench-clone-{fmt}"),
                selection: "live-trace".to_owned(),
                claim_id: "CLAIM-006".to_owned(),
                evidence_id: format!("ev-{fmt}"),
                trace_id: format!("tr-{fmt}"),
                git_sha: sha,
                object_format: fmt.to_owned(),
                toolchain_fingerprint: "nightly-test".to_owned(),
            };
            let receipt = evaluate_benchmark_tail_gate(
                &spike,
                TailBudgetConfig::new(500_000),
                PosteriorRadiusSpec::fixed(1_000),
                &meta,
            )
            .expect("receipt");
            assert_eq!(receipt.exit_code(), 1);
            assert!(receipt.to_json().contains("refused_tail_budget_exceeded"));
            assert!(
                receipt
                    .to_json()
                    .contains("frankengit.galaxy_brain.tail_risk.v1")
            );
        }
    }
}
