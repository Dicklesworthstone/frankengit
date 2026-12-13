//! Local pure-Rust semantic reranking contract selected by `ADR-0006` (D10).
//!
//! Key constitutional invariants enforced here:
//! - **Lexical-first / shipped conservative default:** `SemanticModelPolicy::LexicalFirstNoModel`
//!   is the shipped interim profile per `ADR-0006` — zero bundled neural weights,
//!   zero model downloads, and zero runtime network calls.
//! - **Contract shape for future admitted offline artifacts (`OfflinePureRust`):**
//!   any caller-supplied pure-Rust reranker must carry a non-network manifest,
//!   a canonical parameter digest matching its weights, a recorded license,
//!   declared supported targets, and bounded dimensions. (No disk model loader or
//!   bundled neural weights ship today; `SparseIntegerReranker` provides the
//!   deterministic Q16 contract implementation.)
//! - **Calibrated statistical fallback (`AGENTS.md` §8 / `fgit-statistics`):**
//!   any regime drift (live `CusumConfig` threshold crossing or `PolicyGate`
//!   trigger), support failure, evidence gap, stale window, or numeric bound
//!   violation (`RegimeBinding::saturated` or `check_assumptions`) selects the
//!   deterministic fallback rather than guessing.
//! - **No floats:** all scoring uses exact integer Q16 arithmetic.

use std::collections::{BTreeMap, BTreeSet};

use fgit_codec::Encoder;
use fgit_statistics::evidence::StatisticalEvidenceBody;
use fgit_statistics::fallback::{FallbackTrigger, PolicyGate, PolicySelection};
use fgit_statistics::regime::CusumConfig;
use fgit_types::{AsciiSlug, Digest};

use crate::generation::GraphGenerationId;

use super::{
    BudgetDimension, CancellationPoint, InitialCandidate, RefinementBudget,
    RefinementFailureReason, RefinementProfileId, SearchGenerationVector, refinement_digest,
};

/// Returns `true` when `uri` specifies any network, remote, or non-local
/// scheme forbidden by `ADR-0006` ("Offline by default. No build-time or
/// first-run download.").
///
/// Only explicit local filesystem paths, `local://...`, and hostless
/// `file:///...` URIs are admitted; protocol-relative `//...` and all other
/// `<scheme>://` URIs (including `http://`, `https://`, `ftp://`, `ssh://`,
/// `ws://`, `wss://`, `s3://`, `gs://`, `git://`, `file://remote-host/...`)
/// fail closed.
fn is_forbidden_network_uri(uri: &str) -> bool {
    let trimmed = uri.trim();
    if trimmed.is_empty() {
        return false;
    }
    let lower = trimmed.to_ascii_lowercase();
    if lower.starts_with("//") {
        return true;
    }
    if lower.contains("://") {
        return !(lower.starts_with("local://") || lower.starts_with("file:///"));
    }
    false
}

/// Sparse deterministic integer feature vector for one pre-authorized
/// candidate or query.
///
/// Keys are bounded dimension indices (`0..feature_dim`) and values are Q16
/// fixed-point integer weights (never `f32`/`f64`).
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct SemanticFeatureVector {
    /// Sorted, duplicate-free `(dimension, weight_q16)` entries.
    pub weights: BTreeMap<u16, i32>,
    /// Token count accounted against `RefinementBudget::max_model_tokens`.
    pub token_count: u64,
}

impl SemanticFeatureVector {
    /// Builds a deterministic feature vector from `(dimension, weight_q16)` pairs.
    #[must_use]
    pub fn new(entries: impl IntoIterator<Item = (u16, i32)>, token_count: u64) -> Self {
        let mut weights: BTreeMap<u16, i32> = BTreeMap::new();
        for (dim, val) in entries {
            let slot = weights.entry(dim).or_insert(0_i32);
            *slot = slot.saturating_add(val);
        }
        Self {
            weights,
            token_count,
        }
    }
}

/// Pinned offline artifact manifest required by `ADR-0006` (D10) for any
/// admitted pure-Rust semantic reranker.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SemanticArtifactManifest {
    /// Stable artifact identifier slug.
    pub artifact_id: AsciiSlug,
    /// Pinned semantic generation matching `SearchGenerationVector.semantic_generation`.
    pub semantic_generation: GraphGenerationId,
    /// Exact committed repository position this semantic generation belongs to.
    pub source_rcr_id: fgit_types::RepositoryCommitId,
    /// Exact forge position root matching the generation vector.
    pub source_forge_position_root: Digest,
    /// Pinned digest over the canonical artifact weights/parameters.
    pub artifact_digest: Digest,
    /// Recorded SPDX / local license slug (required by `ADR-0006`).
    pub license: AsciiSlug,
    /// Targets supported by this pure-Rust offline artifact.
    pub supported_targets: BTreeSet<AsciiSlug>,
    /// Optional local artifact path/URI; any network scheme is refused closed.
    pub source_uri: Option<String>,
    /// Maximum feature dimension admitted by this artifact.
    pub feature_dim: u16,
    /// Maximum tokens per query+candidate evaluation.
    pub max_tokens: u64,
}

/// Typed reason why semantic refinement abstained and fell back cleanly.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum SemanticFallbackReason {
    /// Default `ADR-0006` interim conservative profile: no model configured.
    ModelAbsent,
    /// Semantic channel explicitly disabled by operator/request policy.
    DisabledByPolicy,
    /// Current target is not in the artifact's `supported_targets`.
    UnsupportedTarget { target: AsciiSlug },
    /// Artifact manifest attempted a forbidden network download/URI.
    NetworkDownloadForbidden { uri: String },
    /// Artifact manifest or weight payload failed structural validation.
    MalformedArtifact { detail: String },
    /// Computed artifact digest did not match the pinned manifest digest.
    ArtifactDigestMismatch,
    /// Statistical gate triggered deterministic fallback (regime drift, missing
    /// support, evidence gap, stale window, or numeric bound violation).
    StatisticalFallback { trigger: FallbackTrigger },
}

/// Pure-Rust offline semantic reranker contract selected by D10 (`ADR-0006`).
pub trait PureRustSemanticReranker {
    /// The pinned manifest describing this offline artifact.
    fn manifest(&self) -> &SemanticArtifactManifest;

    /// Verifies artifact integrity against the pinned manifest digest and
    /// checks all structural bounds before any candidate is scored.
    fn verify_artifact(&self) -> Result<(), SemanticFallbackReason>;

    /// Deterministically scores one pre-authorized candidate against the
    /// query feature vector using exact integer Q16 arithmetic.
    ///
    /// Returns `(boost_q16, work_units_consumed)`.
    fn score_authorized_candidate(
        &self,
        query: &SemanticFeatureVector,
        candidate: &SemanticFeatureVector,
    ) -> Result<(u64, u64), RefinementFailureReason>;
}

/// Real, deterministic, pure-Rust offline sparse-feature integer reranker.
///
/// Computes exact fixed-point Q16 weighted inner products over pre-authorized
/// sparse feature vectors with pinned per-dimension calibration weights, zero
/// floating-point operations, zero external runtime, and cryptographic manifest
/// verification.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SparseIntegerReranker {
    manifest: SemanticArtifactManifest,
    /// Per-dimension calibration weights in Q16 (`0..manifest.feature_dim`).
    dimension_weights_q16: BTreeMap<u16, i32>,
    /// Maximum Q16 boost emitted per candidate (bounds score amplification).
    max_boost_q16: u64,
}

impl SparseIntegerReranker {
    /// Computes the canonical digest for a `(feature_dim, max_boost_q16,
    /// dimension_weights_q16)` artifact payload so manifests pin exact weights.
    pub fn canonical_artifact_digest(
        feature_dim: u16,
        max_boost_q16: u64,
        dimension_weights_q16: &BTreeMap<u16, i32>,
    ) -> Result<Digest, fgit_codec::CodecRefusal> {
        let mut encoder = Encoder::new();
        encoder.write_scalar(u64::from(feature_dim));
        encoder.write_scalar(max_boost_q16);
        let pairs: Vec<(u16, i32)> = dimension_weights_q16
            .iter()
            .map(|(&dim, &w)| (dim, w))
            .collect();
        encoder.write_sequence("semantic.weights", &pairs, |out, (dim, w)| {
            out.write_scalar(u64::from(*dim));
            out.write_scalar(i64::from(*w));
            Ok(())
        })?;
        refinement_digest(b"sparse-integer-reranker-v1", encoder.as_bytes())
    }

    /// Constructs a `SparseIntegerReranker` from its manifest and integer weights.
    #[must_use]
    pub const fn new(
        manifest: SemanticArtifactManifest,
        dimension_weights_q16: BTreeMap<u16, i32>,
        max_boost_q16: u64,
    ) -> Self {
        Self {
            manifest,
            dimension_weights_q16,
            max_boost_q16,
        }
    }
}

impl PureRustSemanticReranker for SparseIntegerReranker {
    fn manifest(&self) -> &SemanticArtifactManifest {
        &self.manifest
    }

    fn verify_artifact(&self) -> Result<(), SemanticFallbackReason> {
        if self.manifest.feature_dim == 0 {
            return Err(SemanticFallbackReason::MalformedArtifact {
                detail: "feature_dim must be positive".into(),
            });
        }
        if self.manifest.max_tokens == 0 {
            return Err(SemanticFallbackReason::MalformedArtifact {
                detail: "max_tokens must be positive".into(),
            });
        }
        if self.dimension_weights_q16.is_empty() {
            return Err(SemanticFallbackReason::MalformedArtifact {
                detail: "reranker weight table is empty".into(),
            });
        }
        for &dim in self.dimension_weights_q16.keys() {
            if dim >= self.manifest.feature_dim {
                return Err(SemanticFallbackReason::MalformedArtifact {
                    detail: format!(
                        "weight dimension {dim} exceeds declared feature_dim {}",
                        self.manifest.feature_dim
                    ),
                });
            }
        }
        let actual = Self::canonical_artifact_digest(
            self.manifest.feature_dim,
            self.max_boost_q16,
            &self.dimension_weights_q16,
        )
        .map_err(|err| SemanticFallbackReason::MalformedArtifact {
            detail: format!("artifact canonical encoding failed: {err:?}"),
        })?;
        if actual != self.manifest.artifact_digest {
            return Err(SemanticFallbackReason::ArtifactDigestMismatch);
        }
        Ok(())
    }

    fn score_authorized_candidate(
        &self,
        query: &SemanticFeatureVector,
        candidate: &SemanticFeatureVector,
    ) -> Result<(u64, u64), RefinementFailureReason> {
        let mut work_units: u64 = 1;
        let mut accumulator: i128 = 0;
        for (&dim, &q_val) in &query.weights {
            if dim >= self.manifest.feature_dim {
                return Err(RefinementFailureReason::SemanticUnavailable {
                    reason: SemanticFallbackReason::MalformedArtifact {
                        detail: format!(
                            "query feature dimension {dim} exceeds feature_dim {}",
                            self.manifest.feature_dim
                        ),
                    },
                });
            }
            work_units = work_units.saturating_add(1);
            let Some(&c_val) = candidate.weights.get(&dim) else {
                continue;
            };
            let Some(&model_weight) = self.dimension_weights_q16.get(&dim) else {
                continue;
            };
            // Exact integer Q16 product: floor((q * c * w) / 2^32).
            let term = i128::from(q_val)
                .checked_mul(i128::from(c_val))
                .and_then(|v| v.checked_mul(i128::from(model_weight)))
                .ok_or(RefinementFailureReason::ScoreOverflow)?;
            let scaled = term.div_euclid(1_i128 << 32);
            accumulator = accumulator
                .checked_add(scaled)
                .ok_or(RefinementFailureReason::ScoreOverflow)?;
        }
        // Check candidate feature dimensions for malformed inputs too.
        for &dim in candidate.weights.keys() {
            if dim >= self.manifest.feature_dim {
                return Err(RefinementFailureReason::SemanticUnavailable {
                    reason: SemanticFallbackReason::MalformedArtifact {
                        detail: format!(
                            "candidate feature dimension {dim} exceeds feature_dim {}",
                            self.manifest.feature_dim
                        ),
                    },
                });
            }
        }
        // Only positive semantic similarity boosts candidates; negative or zero
        // inner products contribute zero boost without erasing exact Initial matches.
        let boost = if accumulator <= 0 {
            0
        } else {
            let positive = u64::try_from(accumulator).unwrap_or(self.max_boost_q16);
            positive.min(self.max_boost_q16)
        };
        Ok((boost, work_units))
    }
}

/// Complete specification for running an offline pure-Rust D10 reranker under
/// explicit statistical governance (`fgit-statistics`).
pub struct SemanticRerankerSpec<'a> {
    /// Offline pure-Rust reranker implementation (contract shape for a future
    /// admitted offline artifact).
    pub reranker: &'a dyn PureRustSemanticReranker,
    /// Query sparse feature vector (authorized query material).
    pub query_features: SemanticFeatureVector,
    /// Section 33 fail-closed statistical policy gate (all 5 triggers checked).
    pub policy_gate: PolicyGate,
    /// Optional CUSUM detector configuration evaluated directly against
    /// `statistical_evidence.regime` so an alarmed detector (`detector_high > threshold`
    /// or `detector_low < -threshold`) triggers `FallbackTrigger::RegimeAlarm`
    /// automatically even if `policy_gate` is all-clear.
    pub regime_config: Option<CusumConfig>,
    /// Identity-bound statistical evidence carrying all 7 `AGENTS.md` §8 bindings.
    pub statistical_evidence: StatisticalEvidenceBody,
}

/// D10 (`ADR-0006`) semantic channel policy for one refinement execution.
pub enum SemanticModelPolicy<'a> {
    /// Shipped default interim conservative profile (`ADR-0006`): no model,
    /// zero downloads, zero network calls; lexical/path/symbol (+ optional
    /// graph) remains complete and authoritative.
    LexicalFirstNoModel,
    /// Explicitly disabled by caller/operator configuration.
    Disabled,
    /// Offline pure-Rust reranker guarded by manifest digest, target matrix,
    /// offline URI check, token budget, and `fgit-statistics` fallback gate.
    OfflinePureRust(SemanticRerankerSpec<'a>),
}

/// Deterministic outcome of evaluating the D10 semantic refinement channel.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum SemanticChannelOutcome {
    /// Reranker passed manifest, generation, target, statistical, and budget
    /// checks and scored every pre-authorized candidate.
    Applied {
        /// Map from `candidate_id` to Q16 boost.
        scores: BTreeMap<Vec<u8>, u64>,
        /// Canonical parameter digest of the verified pure-Rust reranker.
        artifact_digest: Digest,
        /// Identity-bound statistical evidence authorizing candidate selection.
        evidence: StatisticalEvidenceBody,
        /// Total work units consumed.
        work_units: u64,
        /// Total tokens consumed across query and authorized candidates.
        tokens_consumed: u64,
        /// Working memory bytes accounted for query features and score outputs.
        memory_bytes: usize,
    },
    /// Semantic channel abstained cleanly; `Initial` remains completely usable.
    Fallback {
        reason: SemanticFallbackReason,
        evidence: Option<StatisticalEvidenceBody>,
    },
}

/// Evaluates the D10 semantic channel over **already-authorized** candidates.
pub(crate) fn run_semantic_refinement(
    generation_vector: &SearchGenerationVector,
    profile: &RefinementProfileId,
    budget: &RefinementBudget,
    memory_already_used: usize,
    authorized_candidates: &[InitialCandidate],
    policy: &SemanticModelPolicy<'_>,
    cancelled_at: &mut impl FnMut(CancellationPoint) -> bool,
) -> Result<SemanticChannelOutcome, RefinementFailureReason> {
    match policy {
        SemanticModelPolicy::LexicalFirstNoModel => Ok(SemanticChannelOutcome::Fallback {
            reason: SemanticFallbackReason::ModelAbsent,
            evidence: None,
        }),
        SemanticModelPolicy::Disabled => Ok(SemanticChannelOutcome::Fallback {
            reason: SemanticFallbackReason::DisabledByPolicy,
            evidence: None,
        }),
        SemanticModelPolicy::OfflinePureRust(spec) => {
            if cancelled_at(CancellationPoint::BeforeSemanticChannel) {
                return Err(RefinementFailureReason::Cancelled {
                    at: CancellationPoint::BeforeSemanticChannel,
                });
            }
            let manifest = spec.reranker.manifest();

            // 1. Offline-only enforcement (`ADR-0006` §5): refuse any remote/network URI.
            if let Some(uri) = &manifest.source_uri
                && is_forbidden_network_uri(uri)
            {
                return Ok(SemanticChannelOutcome::Fallback {
                    reason: SemanticFallbackReason::NetworkDownloadForbidden { uri: uri.clone() },
                    evidence: Some(spec.statistical_evidence.clone()),
                });
            }

            // 2. Single immutable generation vector check (hard refusal on mix).
            let expected_sem_gen = generation_vector.semantic_generation.ok_or_else(|| {
                RefinementFailureReason::MixedGeneration {
                    channel: "semantic",
                    detail:
                        "semantic reranker supplied without pinned semantic_generation in vector"
                            .into(),
                }
            })?;
            if manifest.semantic_generation != expected_sem_gen {
                return Err(RefinementFailureReason::MixedGeneration {
                    channel: "semantic",
                    detail: "semantic artifact generation differs from SearchGenerationVector"
                        .into(),
                });
            }
            if manifest.source_rcr_id != generation_vector.source_rcr_id {
                return Err(RefinementFailureReason::MixedGeneration {
                    channel: "semantic",
                    detail:
                        "semantic artifact source_rcr_id differs from Initial generation vector"
                            .into(),
                });
            }
            if manifest.source_forge_position_root != generation_vector.source_forge_position_root {
                return Err(RefinementFailureReason::MixedGeneration {
                    channel: "semantic",
                    detail:
                        "semantic artifact forge position differs from Initial generation vector"
                            .into(),
                });
            }

            // 3. Target support check (`ADR-0006`).
            if !manifest.supported_targets.contains(&profile.target) {
                return Ok(SemanticChannelOutcome::Fallback {
                    reason: SemanticFallbackReason::UnsupportedTarget {
                        target: profile.target,
                    },
                    evidence: Some(spec.statistical_evidence.clone()),
                });
            }

            // 4. Artifact integrity & structural bounds verification.
            if let Err(reason) = spec.reranker.verify_artifact() {
                return Ok(SemanticChannelOutcome::Fallback {
                    reason,
                    evidence: Some(spec.statistical_evidence.clone()),
                });
            }

            // 5. Statistical regime-drift / support gate (`AGENTS.md` §8 & `fgit-statistics`).
            //    Check the live `PolicyGate`, stored `StatisticalEvidenceBody.policy`,
            //    `regime.saturated` (`NumericBoundViolation`), AND any attached
            //    `CusumConfig` assumptions + live threshold crossing (`RegimeAlarm`).
            if let PolicySelection::Fallback(trigger) = spec.policy_gate.select() {
                let mut evidence = spec.statistical_evidence.clone();
                evidence.policy = PolicySelection::Fallback(trigger);
                return Ok(SemanticChannelOutcome::Fallback {
                    reason: SemanticFallbackReason::StatisticalFallback { trigger },
                    evidence: Some(evidence),
                });
            }
            if let PolicySelection::Fallback(trigger) = spec.statistical_evidence.policy {
                return Ok(SemanticChannelOutcome::Fallback {
                    reason: SemanticFallbackReason::StatisticalFallback { trigger },
                    evidence: Some(spec.statistical_evidence.clone()),
                });
            }
            if spec.statistical_evidence.regime.saturated {
                let trigger = FallbackTrigger::NumericBoundViolation;
                let mut evidence = spec.statistical_evidence.clone();
                evidence.policy = PolicySelection::Fallback(trigger);
                return Ok(SemanticChannelOutcome::Fallback {
                    reason: SemanticFallbackReason::StatisticalFallback { trigger },
                    evidence: Some(evidence),
                });
            }
            if let Some(cusum_cfg) = spec.regime_config {
                if cusum_cfg.check_assumptions().is_err() {
                    let trigger = FallbackTrigger::NumericBoundViolation;
                    let mut evidence = spec.statistical_evidence.clone();
                    evidence.policy = PolicySelection::Fallback(trigger);
                    return Ok(SemanticChannelOutcome::Fallback {
                        reason: SemanticFallbackReason::StatisticalFallback { trigger },
                        evidence: Some(evidence),
                    });
                }
                let regime = spec.statistical_evidence.regime;
                let alarmed = regime.detector_high > cusum_cfg.threshold
                    || regime.detector_low < cusum_cfg.threshold.saturating_neg();
                if alarmed {
                    let trigger = FallbackTrigger::RegimeAlarm;
                    let mut evidence = spec.statistical_evidence.clone();
                    evidence.policy = PolicySelection::Fallback(trigger);
                    return Ok(SemanticChannelOutcome::Fallback {
                        reason: SemanticFallbackReason::StatisticalFallback { trigger },
                        evidence: Some(evidence),
                    });
                }
            }

            // 6. Memory and token budget checks BEFORE scoring authorized candidates.
            let mut semantic_memory_bytes = spec
                .query_features
                .weights
                .len()
                .saturating_mul(16)
                .saturating_add(128);
            let total_mem = memory_already_used.saturating_add(semantic_memory_bytes);
            if total_mem > budget.max_memory_bytes {
                return Err(RefinementFailureReason::BudgetExceeded {
                    dimension: BudgetDimension::MemoryBytes,
                    limit: budget.max_memory_bytes as u64,
                    observed: total_mem as u64,
                });
            }

            let token_limit = budget.max_model_tokens.min(manifest.max_tokens);
            let mut tokens_consumed = spec.query_features.token_count;
            if tokens_consumed > token_limit {
                return Err(RefinementFailureReason::BudgetExceeded {
                    dimension: BudgetDimension::ModelTokens,
                    limit: token_limit,
                    observed: tokens_consumed,
                });
            }

            // 7. Score each pre-authorized candidate deterministically with
            //    internal cancellation and memory checkpoints.
            let mut scores = BTreeMap::new();
            let mut work_units: u64 = 0;
            for candidate in authorized_candidates {
                if cancelled_at(CancellationPoint::BeforeSemanticChannel) {
                    return Err(RefinementFailureReason::Cancelled {
                        at: CancellationPoint::BeforeSemanticChannel,
                    });
                }
                let Some(features) = &candidate.semantic_features else {
                    continue;
                };
                tokens_consumed = tokens_consumed.saturating_add(features.token_count);
                if tokens_consumed > token_limit {
                    return Err(RefinementFailureReason::BudgetExceeded {
                        dimension: BudgetDimension::ModelTokens,
                        limit: token_limit,
                        observed: tokens_consumed,
                    });
                }
                let (boost, step_work) = spec
                    .reranker
                    .score_authorized_candidate(&spec.query_features, features)?;
                work_units = work_units.saturating_add(step_work);
                if work_units > budget.max_work_units {
                    return Err(RefinementFailureReason::BudgetExceeded {
                        dimension: BudgetDimension::WorkUnits,
                        limit: budget.max_work_units,
                        observed: work_units,
                    });
                }
                semantic_memory_bytes = semantic_memory_bytes
                    .saturating_add(candidate.candidate_id.len())
                    .saturating_add(32);
                let total_mem = memory_already_used.saturating_add(semantic_memory_bytes);
                if total_mem > budget.max_memory_bytes {
                    return Err(RefinementFailureReason::BudgetExceeded {
                        dimension: BudgetDimension::MemoryBytes,
                        limit: budget.max_memory_bytes as u64,
                        observed: total_mem as u64,
                    });
                }
                scores.insert(candidate.candidate_id.clone(), boost);
            }

            Ok(SemanticChannelOutcome::Applied {
                scores,
                artifact_digest: manifest.artifact_digest,
                evidence: spec.statistical_evidence.clone(),
                work_units,
                tokens_consumed,
                memory_bytes: semantic_memory_bytes,
            })
        }
    }
}
