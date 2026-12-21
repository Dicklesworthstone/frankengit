//! End-to-end progressive refinement orchestrator (`Initial` → `Refined` |
//! `RefinementFailed`) with authorization-before-disclosure, cancellation
//! drain/finalize at every step, finite budgets, tenant-scoped caching, and
//! closed deterministic tie-breaking.

use std::collections::BTreeMap;

use fgit_codec::wire::CanonicalBody;
use fgit_codec::{CodecRefusal, Encoder};
use fgit_statistics::authority::EffectClass;
use fgit_statistics::evidence::StatisticalEvidenceBody;
use fgit_statistics::fallback::PolicySelection;
use fgit_types::Digest;

use super::authorization::{CandidateAuthorizer, RefinementCacheKey, TenantScopedRefinementCache};
use super::graph_channel::{
    GraphRefinementInput, ProjectedAuthorizedGraph, execute_projected_graph_refinement,
    project_authorized_graph,
};
use super::semantic_channel::{
    SemanticChannelOutcome, SemanticFallbackReason, SemanticModelPolicy, run_semantic_refinement,
};
use super::{
    AdvisoryRefinementReceipt, BudgetDimension, CancellationPoint, InitialCandidate, InitialFrame,
    ProgressiveRefinementStream, REFINEMENT_ARITHMETIC_PROFILE, REFINEMENT_TIE_BREAK_POLICY,
    RefinedCandidate, RefinedFrame, RefinementChannel, RefinementExplanation,
    RefinementFailedFrame, RefinementFailureReason, RefinementIdentity, RefinementProtocolError,
    refinement_digest,
};

fn compute_channels_config_digest(
    options: RefinementOptions,
    graph_input: Option<&GraphRefinementInput>,
    projected_graph: Option<&ProjectedAuthorizedGraph>,
    semantic_policy: &SemanticModelPolicy<'_>,
    authorized_candidates: &[InitialCandidate],
) -> Result<Digest, CodecRefusal> {
    let mut encoder = Encoder::new();
    encoder.write_bool(options.allow_graph_only_refinement);
    encoder.write_bool(options.require_semantic_channel);

    match (graph_input, projected_graph) {
        (Some(graph), Some(projected)) => {
            encoder.write_bool(true);
            encoder.write_bool(graph.directed);
            encoder.write_digest(&projected.authorized_view_digest)?;
            encoder.write_scalar(u64::from(graph.pagerank.iterations()));
            encoder.write_scalar(u64::from(graph.pagerank.damping_parts_per_million()));
            encoder.write_digest(&graph.resource_receipt_root)?;
            encoder.write_scalar(u64::from(graph.weight.multiplier));
        }
        _ => encoder.write_bool(false),
    }

    match semantic_policy {
        SemanticModelPolicy::LexicalFirstNoModel => encoder.write_scalar(0_u64),
        SemanticModelPolicy::Disabled => encoder.write_scalar(1_u64),
        SemanticModelPolicy::OfflinePureRust(spec) => {
            encoder.write_scalar(2_u64);
            let manifest = spec.reranker.manifest();
            encoder.write_bytes("sem.artifact_id", manifest.artifact_id.as_bytes())?;
            encoder.write_digest(&manifest.artifact_digest)?;
            encoder.write_bytes("sem.license", manifest.license.as_bytes())?;
            match &manifest.source_uri {
                Some(uri) => {
                    encoder.write_bool(true);
                    encoder.write_bytes("sem.uri", uri.as_bytes())?;
                }
                None => encoder.write_bool(false),
            }
            encoder.write_scalar(u64::from(manifest.feature_dim));
            encoder.write_scalar(manifest.max_tokens);
            encoder.write_scalar(spec.query_features.token_count);
            let qpairs: Vec<(u16, i32)> = spec
                .query_features
                .weights
                .iter()
                .map(|(&d, &w)| (d, w))
                .collect();
            encoder.write_sequence("sem.query_weights", &qpairs, |out, (d, w)| {
                out.write_scalar(u64::from(*d));
                out.write_scalar(i64::from(*w));
                Ok(())
            })?;
            let gate_tag: u64 = match spec.policy_gate.select() {
                PolicySelection::Candidate => 0,
                PolicySelection::Fallback(trigger) => 1 + trigger.index() as u64,
            };
            encoder.write_scalar(gate_tag);
            match spec.regime_config {
                Some(cfg) => {
                    encoder.write_bool(true);
                    encoder.write_scalar(cfg.target);
                    encoder.write_scalar(cfg.slack);
                    encoder.write_scalar(cfg.threshold);
                    encoder.write_scalar(cfg.max_deviation);
                    encoder.write_scalar(u64::from(cfg.max_observations));
                }
                None => encoder.write_bool(false),
            }
            spec.statistical_evidence.write_payload(&mut encoder)?;
        }
    }

    encoder.write_sequence(
        "cand.annotations",
        authorized_candidates,
        |out, candidate| {
            out.write_bytes("cand.id", &candidate.candidate_id)?;
            match candidate.graph_node {
                Some(node) => {
                    out.write_bool(true);
                    out.write_scalar(node.get());
                }
                None => out.write_bool(false),
            }
            match &candidate.semantic_features {
                Some(vec) => {
                    out.write_bool(true);
                    out.write_scalar(vec.token_count);
                    let pairs: Vec<(u16, i32)> =
                        vec.weights.iter().map(|(&d, &w)| (d, w)).collect();
                    out.write_sequence("cand.sem_weights", &pairs, |sub, (d, w)| {
                        sub.write_scalar(u64::from(*d));
                        sub.write_scalar(i64::from(*w));
                        Ok(())
                    })?;
                }
                None => out.write_bool(false),
            }
            Ok(())
        },
    )?;

    refinement_digest(b"refinement-channels-config-v1", encoder.as_bytes())
}

/// Behavioral switches controlling when channel abstention produces
/// `Refined` (with explicit fallback metadata) vs `RefinementFailed`.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct RefinementOptions {
    /// When `true` (default), if the graph channel refines successfully while
    /// the semantic channel abstains cleanly under `ADR-0006` (`ModelAbsent`,
    /// `DisabledByPolicy`, `UnsupportedTarget`, or `StatisticalFallback`),
    /// emit `Refined` carrying the graph refinement PLUS explicit
    /// `semantic_fallback` and `statistical_evidence`.
    ///
    /// If NO refinement channel applied (e.g. no graph input AND semantic
    /// abstained) or `require_semantic_channel` is `true`, emit typed
    /// `RefinementFailed` while preserving `Initial`.
    pub allow_graph_only_refinement: bool,
    /// When `true`, semantic fallback (`ModelAbsent`, `RegimeDrift`, etc.)
    /// forces `RefinementFailed` even if the graph channel succeeded.
    pub require_semantic_channel: bool,
}

impl Default for RefinementOptions {
    fn default() -> Self {
        Self {
            allow_graph_only_refinement: true,
            require_semantic_channel: false,
        }
    }
}

/// Result of running [`RefinementPipeline::execute`]: the closed progressive
/// stream (always retaining its immutable `InitialFrame`) plus the emitted
/// terminal phase.
#[derive(Clone, Debug)]
pub struct RefinementExecution {
    /// Complete progressive stream (`Initial` + `Refined` or `RefinementFailed`).
    pub stream: ProgressiveRefinementStream,
}

/// Complete input bundle for one progressive refinement execution.
pub struct RefinementRequest<'a> {
    /// Query, generation vector, authorization scope, budget, and profile identity.
    pub identity: RefinementIdentity,
    /// Unfiltered `Initial` candidates; authorization runs BEFORE disclosure,
    /// rank assignment, caching, or any refinement channel work.
    pub initial_candidates: &'a [InitialCandidate],
    /// Optional FG-031 immutable graph view for graph PPR refinement.
    pub graph_input: Option<&'a GraphRefinementInput>,
    /// D10 (`ADR-0006`) semantic model/fallback policy.
    pub semantic_policy: SemanticModelPolicy<'a>,
    /// Authorization-before-disclosure predicate.
    pub authorizer: &'a dyn CandidateAuthorizer,
    /// Progressive fallback behavior flags.
    pub options: RefinementOptions,
}

/// Stateless progressive refinement pipeline orchestrator.
#[derive(Clone, Copy, Debug, Default)]
pub struct RefinementPipeline;

impl RefinementPipeline {
    /// Executes progressive search refinement end-to-end:
    ///
    /// 1. Authorizes initial candidates BEFORE constructing or emitting
    ///    `InitialFrame` so unauthorized hits never leak into `Initial`,
    ///    aggregate counts, cache keys, graph seeds, or semantic features.
    /// 2. Emits the immutable `InitialFrame` first (`Idle` → `InitialEmitted`).
    /// 3. Validates budgets and checks cancellation at every stage (8
    ///    `CancellationPoint`s), draining cleanly without cache writes if
    ///    cancelled.
    /// 4. Consults the optional [`TenantScopedRefinementCache`].
    /// 5. Executes FG-031 graph refinement (pre-authorized subgraph PPR) and
    ///    D10 offline semantic refinement (guarded by `fgit-statistics`).
    /// 6. Fuses scores with checked Q16 integer arithmetic, sorts under the
    ///    closed tie-break policy, builds per-item [`RefinementExplanation`]s,
    ///    and closes the stream with either `Refined` or `RefinementFailed`
    ///    (never mutating or retracting `Initial`).
    pub fn execute(
        request: RefinementRequest<'_>,
        mut cache: Option<&mut TenantScopedRefinementCache>,
        cancelled_at: &mut impl FnMut(CancellationPoint) -> bool,
    ) -> Result<RefinementExecution, RefinementProtocolError> {
        let RefinementRequest {
            identity,
            initial_candidates: raw_initial_candidates,
            graph_input,
            semantic_policy,
            authorizer,
            options,
        } = request;
        let mut stream = ProgressiveRefinementStream::new();

        // Checkpoint 1: BeforeAuthorize — checked BEFORE invoking `authorizer`
        // so cancellation stops immediately with zero candidate authorization calls.
        let mut cancelled_before_initial: Option<CancellationPoint> = None;
        let mut authorized_initial: Vec<InitialCandidate> = Vec::new();
        let mut hard_candidate_cap_exceeded = false;

        if cancelled_at(CancellationPoint::BeforeAuthorize) {
            cancelled_before_initial = Some(CancellationPoint::BeforeAuthorize);
        } else {
            // Authorization precedes Initial emission, counts, and any channel work.
            // Bound raw candidate admission before cloning so an adversarial input
            // cannot force unbounded allocation (`AGENTS.md` §14).
            let hard_raw_cap = super::RefinementBudget::HARD_MAX_CANDIDATES.saturating_mul(16);
            let raw_cap_exceeded = raw_initial_candidates.len() > hard_raw_cap;
            let bounded_raw = if raw_cap_exceeded {
                &raw_initial_candidates[..hard_raw_cap]
            } else {
                raw_initial_candidates
            };

            authorized_initial.reserve(
                bounded_raw
                    .len()
                    .min(super::RefinementBudget::HARD_MAX_CANDIDATES.saturating_add(1)),
            );
            hard_candidate_cap_exceeded = raw_cap_exceeded;
            for candidate in bounded_raw {
                // Checkpoint 2: DuringAuthorize — checked inside the candidate
                // authorization loop so cancellation drains before running up to
                // `hard_raw_cap` authorization calls.
                if cancelled_at(CancellationPoint::DuringAuthorize) {
                    cancelled_before_initial = Some(CancellationPoint::DuringAuthorize);
                    break;
                }
                if !authorizer.authorizes_candidate(
                    &identity.capability_scope,
                    &candidate.candidate_id,
                    candidate.blob_id,
                ) {
                    continue;
                }
                if authorized_initial.len() > super::RefinementBudget::HARD_MAX_CANDIDATES {
                    hard_candidate_cap_exceeded = true;
                    break;
                }
                authorized_initial.push(candidate.clone());
            }
        }
        // Deduplicate & order authorized initial candidates deterministically
        // by `(initial_rank ASC, initial_score_q16 DESC, candidate_id ASC, blob_id ASC)`
        // so input permutation cannot perturb Initial digest, ranks, or scores.
        authorized_initial.sort_by(|left, right| {
            left.initial_rank
                .cmp(&right.initial_rank)
                .then_with(|| right.initial_score_q16.cmp(&left.initial_score_q16))
                .then_with(|| left.candidate_id.cmp(&right.candidate_id))
                .then_with(|| left.blob_id.cmp(&right.blob_id))
        });
        // Keep the best-ranked occurrence. The lexical frame digest does not
        // include the graph or feature bindings, but they do affect refinement.
        // Never let arrival order choose between contradictory bindings at a tie.
        let mut positions: BTreeMap<Vec<u8>, usize> = BTreeMap::new();
        let mut deduped_initial: Vec<InitialCandidate> =
            Vec::with_capacity(authorized_initial.len());
        let mut conflicting_source = false;
        let mut conflicting_annotations = false;
        for candidate in authorized_initial {
            if let Some(&index) = positions.get(&candidate.candidate_id) {
                let best = &mut deduped_initial[index];
                if best.blob_id != candidate.blob_id {
                    conflicting_source = true;
                } else if best.initial_rank == candidate.initial_rank
                    && best.initial_score_q16 == candidate.initial_score_q16
                {
                    if best.graph_node != candidate.graph_node {
                        best.graph_node = None;
                        conflicting_annotations = true;
                    }
                    if best.semantic_features != candidate.semantic_features {
                        best.semantic_features = None;
                        conflicting_annotations = true;
                    }
                }
                continue;
            }
            positions.insert(candidate.candidate_id.clone(), deduped_initial.len());
            deduped_initial.push(candidate);
        }
        // Reassign contiguous 1-based ranks strictly over authorized items so
        // an unauthorized item sitting at rank 1 cannot leave a rank-number gap
        // (no existence oracle via missing rank numbers!).
        for (idx, candidate) in deduped_initial.iter_mut().enumerate() {
            candidate.initial_rank = u32::try_from(idx + 1).unwrap_or(u32::MAX);
        }

        let initial_frame = match InitialFrame::build(identity.clone(), deduped_initial) {
            Ok(frame) => frame,
            Err(err) => {
                // Even if codec failed while building Initial, we cannot emit
                // a corrupted Initial frame.
                let empty_identity = identity.clone();
                let fallback_initial = InitialFrame::build(empty_identity, Vec::new())
                    .map_err(|_| RefinementProtocolError::InitialBindingMismatch)?;
                let initial_digest = fallback_initial.frame_digest;
                stream.emit_initial(fallback_initial)?;
                stream.emit_refinement_failed(RefinementFailedFrame {
                    identity,
                    initial_frame_digest: initial_digest,
                    initial_preserved: true,
                    drained: true,
                    reason: RefinementFailureReason::CodecFailure {
                        detail: format!("{err:?}"),
                    },
                    statistical_evidence: None,
                    work_units_consumed: 0,
                })?;
                return Ok(RefinementExecution { stream });
            }
        };
        let initial_digest = initial_frame.frame_digest;
        stream.emit_initial(initial_frame)?;

        // Helper closure to close the stream cleanly with RefinementFailed
        // while keeping `InitialFrame` completely intact.
        let fail = |stream: &mut ProgressiveRefinementStream,
                    reason: RefinementFailureReason,
                    statistical_evidence: Option<StatisticalEvidenceBody>,
                    work_units_consumed: u64|
         -> Result<RefinementExecution, RefinementProtocolError> {
            stream.emit_refinement_failed(RefinementFailedFrame {
                identity: identity.clone(),
                initial_frame_digest: initial_digest,
                initial_preserved: true,
                drained: true,
                reason,
                statistical_evidence,
                work_units_consumed,
            })?;
            Ok(RefinementExecution {
                stream: std::mem::take(stream),
            })
        };

        let mut work_units: u64 = 0;

        if let Some(point) = cancelled_before_initial {
            return fail(
                &mut stream,
                RefinementFailureReason::Cancelled { at: point },
                None,
                work_units,
            );
        }

        if conflicting_source || conflicting_annotations {
            let detail = if conflicting_source {
                "duplicate candidate_id carried conflicting blob_ids"
            } else {
                "tied candidate_id carried conflicting refinement annotations"
            };
            return fail(
                &mut stream,
                RefinementFailureReason::MixedGeneration {
                    channel: "initial",
                    detail: detail.into(),
                },
                None,
                work_units,
            );
        }

        // Validate hard finite budgets BEFORE refinement allocations.
        if let Err(reason) = identity.budget.validate() {
            return fail(&mut stream, reason, None, work_units);
        }

        let candidates = stream
            .initial()
            .ok_or(RefinementProtocolError::InitialRequiredFirst)?
            .candidates
            .clone();

        // Enforce candidate-count and working-memory budgets before channel work.
        if hard_candidate_cap_exceeded || candidates.len() > identity.budget.max_candidates {
            let observed = if hard_candidate_cap_exceeded {
                (super::RefinementBudget::HARD_MAX_CANDIDATES as u64).saturating_add(1)
            } else {
                candidates.len() as u64
            };
            return fail(
                &mut stream,
                RefinementFailureReason::BudgetExceeded {
                    dimension: BudgetDimension::Candidates,
                    limit: identity.budget.max_candidates as u64,
                    observed,
                },
                None,
                work_units,
            );
        }

        let mut memory_bytes: usize = 256;
        for candidate in &candidates {
            work_units = work_units.saturating_add(1);
            if work_units > identity.budget.max_work_units {
                return fail(
                    &mut stream,
                    RefinementFailureReason::BudgetExceeded {
                        dimension: BudgetDimension::WorkUnits,
                        limit: identity.budget.max_work_units,
                        observed: work_units,
                    },
                    None,
                    work_units,
                );
            }
            let feature_bytes = candidate
                .semantic_features
                .as_ref()
                .map_or(0, |v| v.weights.len().saturating_mul(16));
            memory_bytes = memory_bytes
                .saturating_add(candidate.candidate_id.len())
                .saturating_add(feature_bytes)
                .saturating_add(192);
            if memory_bytes > identity.budget.max_memory_bytes {
                return fail(
                    &mut stream,
                    RefinementFailureReason::BudgetExceeded {
                        dimension: BudgetDimension::MemoryBytes,
                        limit: identity.budget.max_memory_bytes as u64,
                        observed: memory_bytes as u64,
                    },
                    None,
                    work_units,
                );
            }
        }

        // Project the generation-root-verified, post-authorization graph view
        // BEFORE cache lookup so `RefinementCacheKey` commits to the exact
        // authorized vertices and edges under the current `authorizer` (preventing
        // cross-authorization cache serving after an access revocation within the
        // same generation and principal).
        let projected_graph = if let Some(graph) = graph_input {
            let remaining_work = identity.budget.max_work_units.saturating_sub(work_units);
            if remaining_work == 0 {
                return fail(
                    &mut stream,
                    RefinementFailureReason::BudgetExceeded {
                        dimension: BudgetDimension::WorkUnits,
                        limit: identity.budget.max_work_units,
                        observed: work_units.saturating_add(1),
                    },
                    None,
                    work_units,
                );
            }
            let mut graph_budget = identity.budget;
            graph_budget.max_work_units = remaining_work;
            match project_authorized_graph(
                &identity.generation_vector,
                &identity.capability_scope,
                &graph_budget,
                memory_bytes,
                graph,
                authorizer,
                cancelled_at,
            ) {
                Ok(projected) => Some(projected),
                Err(reason) => return fail(&mut stream, reason, None, work_units),
            }
        } else {
            None
        };

        // Tenant-scoped cache lookup (strictly keyed on tenant/repo/principal/
        // scope/query/genvec/profile/budget/initial_digest/channels_config_digest,
        // where channels_config_digest commits to `projected_graph.authorized_view_digest`).
        let channels_config_digest = match compute_channels_config_digest(
            options,
            graph_input,
            projected_graph.as_ref(),
            &semantic_policy,
            &candidates,
        ) {
            Ok(digest) => digest,
            Err(err) => {
                return fail(
                    &mut stream,
                    RefinementFailureReason::CodecFailure {
                        detail: format!("{err:?}"),
                    },
                    None,
                    work_units,
                );
            }
        };
        let cache_key = match RefinementCacheKey::from_identity(
            &identity,
            initial_digest,
            channels_config_digest,
        ) {
            Ok(key) => key,
            Err(err) => {
                return fail(
                    &mut stream,
                    RefinementFailureReason::CodecFailure {
                        detail: format!("{err:?}"),
                    },
                    None,
                    work_units,
                );
            }
        };
        if let Some(cache_ref) = cache.as_deref_mut() {
            let at = CancellationPoint::BeforeFinalize;
            match cache_ref.get_checked(&cache_key, || {
                if cancelled_at(at) {
                    Err(RefinementFailureReason::Cancelled { at })
                } else {
                    Ok(())
                }
            }) {
                Ok(Some(cached_frame)) => {
                    stream.emit_refined(cached_frame)?;
                    return Ok(RefinementExecution { stream });
                }
                Ok(None) => {}
                Err(reason) => return fail(&mut stream, reason, None, work_units),
            }
        }

        // Checkpoint 3: BeforeGraphChannel
        if cancelled_at(CancellationPoint::BeforeGraphChannel) {
            return fail(
                &mut stream,
                RefinementFailureReason::Cancelled {
                    at: CancellationPoint::BeforeGraphChannel,
                },
                None,
                work_units,
            );
        }

        let mut graph_output = None;
        if let (Some(graph), Some(projected)) = (graph_input, projected_graph.as_ref()) {
            let remaining_work = identity.budget.max_work_units.saturating_sub(work_units);
            if remaining_work == 0 {
                return fail(
                    &mut stream,
                    RefinementFailureReason::BudgetExceeded {
                        dimension: BudgetDimension::WorkUnits,
                        limit: identity.budget.max_work_units,
                        observed: work_units.saturating_add(1),
                    },
                    None,
                    work_units,
                );
            }
            let mut graph_budget = identity.budget;
            graph_budget.max_work_units = remaining_work;
            match execute_projected_graph_refinement(&graph_budget, &candidates, graph, projected) {
                Ok(output) => {
                    work_units = work_units.saturating_add(output.work_units);
                    if work_units > identity.budget.max_work_units {
                        return fail(
                            &mut stream,
                            RefinementFailureReason::BudgetExceeded {
                                dimension: BudgetDimension::WorkUnits,
                                limit: identity.budget.max_work_units,
                                observed: work_units,
                            },
                            None,
                            work_units,
                        );
                    }
                    memory_bytes = memory_bytes.saturating_add(output.memory_bytes);
                    if memory_bytes > identity.budget.max_memory_bytes {
                        return fail(
                            &mut stream,
                            RefinementFailureReason::BudgetExceeded {
                                dimension: BudgetDimension::MemoryBytes,
                                limit: identity.budget.max_memory_bytes as u64,
                                observed: memory_bytes as u64,
                            },
                            None,
                            work_units,
                        );
                    }
                    graph_output = Some(output);
                }
                Err(reason) => return fail(&mut stream, reason, None, work_units),
            }
        }

        // Checkpoint 4: AfterGraphChannel
        if cancelled_at(CancellationPoint::AfterGraphChannel) {
            return fail(
                &mut stream,
                RefinementFailureReason::Cancelled {
                    at: CancellationPoint::AfterGraphChannel,
                },
                None,
                work_units,
            );
        }

        // Checkpoint 5: BeforeSemanticChannel
        if cancelled_at(CancellationPoint::BeforeSemanticChannel) {
            return fail(
                &mut stream,
                RefinementFailureReason::Cancelled {
                    at: CancellationPoint::BeforeSemanticChannel,
                },
                None,
                work_units,
            );
        }

        let remaining_work = identity.budget.max_work_units.saturating_sub(work_units);
        if matches!(semantic_policy, SemanticModelPolicy::OfflinePureRust(_)) && remaining_work == 0
        {
            return fail(
                &mut stream,
                RefinementFailureReason::BudgetExceeded {
                    dimension: BudgetDimension::WorkUnits,
                    limit: identity.budget.max_work_units,
                    observed: work_units.saturating_add(1),
                },
                None,
                work_units,
            );
        }
        let mut semantic_budget = identity.budget;
        semantic_budget.max_work_units = remaining_work.max(1);
        let semantic_outcome = match run_semantic_refinement(
            &identity.generation_vector,
            &identity.profile,
            &semantic_budget,
            memory_bytes,
            &candidates,
            &semantic_policy,
            cancelled_at,
        ) {
            Ok(outcome) => outcome,
            Err(reason) => return fail(&mut stream, reason, None, work_units),
        };

        // Checkpoint 6: AfterSemanticChannel
        if cancelled_at(CancellationPoint::AfterSemanticChannel) {
            return fail(
                &mut stream,
                RefinementFailureReason::Cancelled {
                    at: CancellationPoint::AfterSemanticChannel,
                },
                None,
                work_units,
            );
        }

        let (semantic_scores, semantic_artifact, statistical_evidence, semantic_fallback) =
            match semantic_outcome {
                SemanticChannelOutcome::Applied {
                    scores,
                    artifact_digest,
                    evidence,
                    work_units: sem_work,
                    tokens_consumed: _,
                    memory_bytes: sem_memory,
                } => {
                    work_units = work_units.saturating_add(sem_work);
                    if work_units > identity.budget.max_work_units {
                        return fail(
                            &mut stream,
                            RefinementFailureReason::BudgetExceeded {
                                dimension: BudgetDimension::WorkUnits,
                                limit: identity.budget.max_work_units,
                                observed: work_units,
                            },
                            Some(evidence),
                            work_units,
                        );
                    }
                    memory_bytes = memory_bytes.saturating_add(sem_memory);
                    if memory_bytes > identity.budget.max_memory_bytes {
                        return fail(
                            &mut stream,
                            RefinementFailureReason::BudgetExceeded {
                                dimension: BudgetDimension::MemoryBytes,
                                limit: identity.budget.max_memory_bytes as u64,
                                observed: memory_bytes as u64,
                            },
                            Some(evidence),
                            work_units,
                        );
                    }
                    (scores, Some(artifact_digest), Some(evidence), None)
                }
                SemanticChannelOutcome::Fallback { reason, evidence } => {
                    // Hard artifact/security failures (malformed weights, digest
                    // mismatch, forbidden network download) always emit typed
                    // RefinementFailed unless graph-only fallback is explicitly
                    // requested AND the reason is non-adversarial (ModelAbsent /
                    // DisabledByPolicy / UnsupportedTarget / StatisticalFallback).
                    let is_hard_artifact_error = matches!(
                        reason,
                        SemanticFallbackReason::MalformedArtifact { .. }
                            | SemanticFallbackReason::ArtifactDigestMismatch
                            | SemanticFallbackReason::NetworkDownloadForbidden { .. }
                    );
                    let can_continue_with_graph = options.allow_graph_only_refinement
                        && !options.require_semantic_channel
                        && !is_hard_artifact_error
                        && graph_output.is_some();

                    if !can_continue_with_graph {
                        let failure_reason = match reason {
                            SemanticFallbackReason::StatisticalFallback { trigger } => {
                                RefinementFailureReason::RegimeDrift { trigger }
                            }
                            other => RefinementFailureReason::SemanticUnavailable { reason: other },
                        };
                        return fail(&mut stream, failure_reason, evidence, work_units);
                    }
                    (BTreeMap::new(), None, evidence, Some(reason))
                }
            };

        // Checkpoint 7: DuringMerge
        if cancelled_at(CancellationPoint::DuringMerge) {
            return fail(
                &mut stream,
                RefinementFailureReason::Cancelled {
                    at: CancellationPoint::DuringMerge,
                },
                statistical_evidence,
                work_units,
            );
        }

        // Fuse Initial + Graph PPR + Semantic Offline scores with checked Q16
        // integer arithmetic and closed deterministic tie-breaking.
        struct ScoredRow {
            candidate_id: Vec<u8>,
            blob_id: fgit_types::GitOid,
            initial_rank: u32,
            initial_score_q16: u64,
            graph_boost_q16: u64,
            graph_ppr_raw: Option<u64>,
            semantic_boost_q16: u64,
            semantic_artifact_digest: Option<fgit_types::Digest>,
            final_score_q16: u64,
            channels_applied: Vec<RefinementChannel>,
        }

        let mut rows = Vec::with_capacity(candidates.len());
        for candidate in &candidates {
            if cancelled_at(CancellationPoint::DuringMerge) {
                return fail(
                    &mut stream,
                    RefinementFailureReason::Cancelled {
                        at: CancellationPoint::DuringMerge,
                    },
                    statistical_evidence,
                    work_units,
                );
            }
            work_units = work_units.saturating_add(1);
            if work_units > identity.budget.max_work_units {
                return fail(
                    &mut stream,
                    RefinementFailureReason::BudgetExceeded {
                        dimension: BudgetDimension::WorkUnits,
                        limit: identity.budget.max_work_units,
                        observed: work_units,
                    },
                    statistical_evidence,
                    work_units,
                );
            }
            let mut channels_applied = vec![RefinementChannel::InitialExact];
            let (graph_boost_q16, graph_ppr_raw) = match (&graph_output, candidate.graph_node) {
                (Some(out), Some(node)) => match out.node_scores.get(&node) {
                    Some(&(boost, raw)) => {
                        channels_applied.push(RefinementChannel::GraphPpr);
                        (boost, Some(raw))
                    }
                    None => (0, None),
                },
                _ => (0, None),
            };
            let (semantic_boost_q16, applied_artifact) = match (
                semantic_artifact,
                semantic_scores.get(&candidate.candidate_id),
            ) {
                (Some(digest), Some(&boost)) => {
                    channels_applied.push(RefinementChannel::SemanticOffline);
                    (boost, Some(digest))
                }
                _ => (0, None),
            };
            let Some(final_score_q16) = candidate
                .initial_score_q16
                .checked_add(graph_boost_q16)
                .and_then(|v| v.checked_add(semantic_boost_q16))
            else {
                return fail(
                    &mut stream,
                    RefinementFailureReason::ScoreOverflow,
                    statistical_evidence,
                    work_units,
                );
            };
            channels_applied.sort();
            rows.push(ScoredRow {
                candidate_id: candidate.candidate_id.clone(),
                blob_id: candidate.blob_id,
                initial_rank: candidate.initial_rank,
                initial_score_q16: candidate.initial_score_q16,
                graph_boost_q16,
                graph_ppr_raw,
                semantic_boost_q16,
                semantic_artifact_digest: applied_artifact,
                final_score_q16,
                channels_applied,
            });
        }

        // Closed deterministic tie-break:
        // (final_score_q16 DESC, initial_rank ASC, candidate_id ASC).
        rows.sort_by(|left, right| {
            right
                .final_score_q16
                .cmp(&left.final_score_q16)
                .then_with(|| left.initial_rank.cmp(&right.initial_rank))
                .then_with(|| left.candidate_id.cmp(&right.candidate_id))
        });

        let mut refined_candidates = Vec::with_capacity(rows.len());
        for (idx, row) in rows.into_iter().enumerate() {
            let refined_rank = u32::try_from(idx + 1).unwrap_or(u32::MAX);
            let rank_delta = i64::from(row.initial_rank) - i64::from(refined_rank);
            let rank_delta = i32::try_from(rank_delta).unwrap_or(i32::MAX);
            refined_candidates.push(RefinedCandidate {
                candidate_id: row.candidate_id,
                blob_id: row.blob_id,
                explanation: RefinementExplanation {
                    initial_rank: row.initial_rank,
                    refined_rank,
                    rank_delta,
                    initial_score_q16: row.initial_score_q16,
                    graph_boost_q16: row.graph_boost_q16,
                    graph_ppr_raw: row.graph_ppr_raw,
                    semantic_boost_q16: row.semantic_boost_q16,
                    semantic_artifact_digest: row.semantic_artifact_digest,
                    final_score_q16: row.final_score_q16,
                    channels_applied: row.channels_applied,
                },
            });
        }

        // Checkpoint 8: BeforeFinalize (never writes cache if cancelled here!)
        if cancelled_at(CancellationPoint::BeforeFinalize) {
            return fail(
                &mut stream,
                RefinementFailureReason::Cancelled {
                    at: CancellationPoint::BeforeFinalize,
                },
                statistical_evidence,
                work_units,
            );
        }

        let refined_frame = RefinedFrame {
            identity,
            initial_frame_digest: initial_digest,
            candidates: refined_candidates,
            graph_witness: graph_output.map(|out| out.witness),
            statistical_evidence,
            semantic_fallback,
            receipt: AdvisoryRefinementReceipt {
                effect_class: EffectClass::AnswerAffectingExecution,
                tie_break_policy: REFINEMENT_TIE_BREAK_POLICY,
                arithmetic_profile: REFINEMENT_ARITHMETIC_PROFILE,
                served_from_cache: false,
                work_units_consumed: work_units,
                memory_bytes_used: memory_bytes,
            },
        };

        if let Some(cache_ref) = cache {
            cache_ref.insert(cache_key, refined_frame.clone());
        }

        stream.emit_refined(refined_frame)?;
        Ok(RefinementExecution { stream })
    }
}
