#![forbid(unsafe_code)]
//! Pure-Rust offline local n-gram semantic feature channel and pre-authorized
//! local structural graph builder for live progressive refinement
//! (`frankengit-6f16`, `ADR-0006` / D10).
//!
//! Guarantees:
//! - **100% Offline Pure Rust:** zero external network calls, zero FFI, zero
//!   bundled neural weights, zero floating-point operations.
//! - **Authorization-before-disclosure:** callers supply ONLY pre-authorized
//!   candidate paths/tokens; unauthorized repository paths never enter feature
//!   extraction, graph vertex numbering, or edge lists.
//! - **Permutation invariance:** deterministic canonical sorting assigns exact
//!   vertex IDs and digests independent of candidate arrival order.

use std::collections::{BTreeMap, BTreeSet};

use fgit_codec::CodecRefusal;
use fgit_crypto::{IdentityDomain, internal_object_id, sha256_digest};
use fgit_statistics::evidence::{
    AssumptionSet, RegimeBinding, SequenceWindow, StatisticalEvidenceBody,
};
use fgit_statistics::fallback::PolicySelection;
use fgit_statistics::regime::{Cusum, CusumConfig};
use fgit_types::{
    AsciiSlug, CANONICAL_CODEC_VERSION, Digest, DigestAlgorithmId, DigestBytes, RepositoryCommitId,
    SchemaFamily, SchemaId,
};

use crate::algorithms::{GraphEdge, GraphNodeId, PageRankConfig};
use crate::generation::{
    BuilderProfileId, GraphAuthorityClass, GraphGenerationBody, GraphGenerationId, GraphSchemaId,
    GraphSourceStamp, GraphViewId,
};

use super::graph_channel::{
    GraphRefinementInput, GraphRefinementWeight, canonical_edges_root, canonical_vertices_root,
};
use super::semantic_channel::{
    SemanticArtifactManifest, SemanticFeatureVector, SparseIntegerReranker,
};
use super::{REFINEMENT_ARITHMETIC_PROFILE, SCORE_SCALE_Q16, refinement_digest};

/// Stable offline artifact slug for the local pure-Rust n-gram channel.
pub const LOCAL_NGRAM_ARTIFACT_ID: &str = "fg032c-local-ngram-q16-v1";
/// Feature dimension of the local n-gram channel (`0..256`).
pub const LOCAL_NGRAM_FEATURE_DIM: u16 = 256;
/// Maximum tokens processed per candidate by the local n-gram channel.
pub const LOCAL_NGRAM_MAX_TOKENS: u64 = 16_384;

const LOCAL_SEMANTIC_SCHEMA: SchemaId =
    SchemaId::new(SchemaFamily::from_static("local-ngram-semantic"), 1, 0);

fn add_feature_bucket(
    weights: &mut BTreeMap<u16, i32>,
    tokens: &mut u64,
    tag: u8,
    piece: &[u8],
    boost: i32,
) {
    if piece.is_empty() || *tokens >= LOCAL_NGRAM_MAX_TOKENS {
        return;
    }
    let mut h = 0x811c_9dc5_u32;
    h ^= u32::from(tag);
    h = h.wrapping_mul(0x0100_0193);
    for &b in piece {
        h ^= u32::from(b.to_ascii_lowercase());
        h = h.wrapping_mul(0x0100_0193);
    }
    let dim = u16::try_from(h % u32::from(LOCAL_NGRAM_FEATURE_DIM)).unwrap_or(0);
    let entry = weights.entry(dim).or_insert(0_i32);
    *entry = entry.saturating_add(boost).min(65_536);
    *tokens = tokens.saturating_add(1);
}

fn flush_feature_word(word: &mut Vec<u8>, weights: &mut BTreeMap<u16, i32>, tokens: &mut u64) {
    if word.is_empty() {
        return;
    }
    add_feature_bucket(weights, tokens, 1, word, 16_384);
    if word.len() >= 3 {
        for tri in word.windows(3).take(32) {
            add_feature_bucket(weights, tokens, 3, tri, 8_192);
        }
    }
    word.clear();
}

/// Extracts a deterministic, bounded Q16 sparse integer feature vector from
/// raw path/query/snippet bytes using ASCII-folded words and 3-grams.
///
/// Pure Rust, zero floats, bounded memory, invariant to whitespace splitting.
#[must_use]
pub fn extract_local_ngram_features(bytes: &[u8]) -> SemanticFeatureVector {
    const MAX_SCAN_BYTES: usize = 8_192;
    let slice = &bytes[..bytes.len().min(MAX_SCAN_BYTES)];
    let mut weights: BTreeMap<u16, i32> = BTreeMap::new();
    let mut tokens: u64 = 0;

    let mut word: Vec<u8> = Vec::with_capacity(32);
    for &b in slice {
        if b.is_ascii_alphanumeric() {
            if word.len() < 64 {
                word.push(b.to_ascii_lowercase());
            }
        } else {
            flush_feature_word(&mut word, &mut weights, &mut tokens);
            if tokens >= LOCAL_NGRAM_MAX_TOKENS {
                break;
            }
        }
    }
    if tokens < LOCAL_NGRAM_MAX_TOKENS {
        flush_feature_word(&mut word, &mut weights, &mut tokens);
    }

    if tokens == 0 && !slice.is_empty() {
        add_feature_bucket(
            &mut weights,
            &mut tokens,
            0,
            &slice[..slice.len().min(16)],
            8_192,
        );
    }

    SemanticFeatureVector {
        weights,
        token_count: tokens.max(1).min(LOCAL_NGRAM_MAX_TOKENS),
    }
}

/// Derives the deterministic unit-relevance map `(unit_id -> relevance)` used
/// by [`super::select_celf_context_packet`] from a candidate's path segments,
/// extracted semantic features, and optional graph neighbor IDs.
#[must_use]
pub fn extract_celf_unit_relevances(
    path: &[u8],
    features: &SemanticFeatureVector,
    graph_neighbors: &[u32],
) -> BTreeMap<u32, u64> {
    let mut units: BTreeMap<u32, u64> = BTreeMap::new();
    // 1. Semantic feature units (`0..256`).
    for (&dim, &w) in &features.weights {
        if w > 0 {
            let scaled = u64::try_from(w).unwrap_or(0).saturating_mul(1_000) / SCORE_SCALE_Q16;
            let val = scaled.max(100);
            let slot = units.entry(u32::from(dim)).or_insert(0);
            *slot = slot.saturating_add(val);
        }
    }
    // 2. Directory/module path units (`10_000..11_024`) encourage cross-module diversity.
    for segment in path.split(|&b| b == b'/') {
        if segment.is_empty() {
            continue;
        }
        let mut h = 0x811c_9dc5_u32;
        for &b in segment {
            h ^= u32::from(b.to_ascii_lowercase());
            h = h.wrapping_mul(0x0100_0193);
        }
        let unit = 10_000 + (h % 1_024);
        let slot = units.entry(unit).or_insert(0);
        *slot = slot.saturating_add(1_000);
    }
    // 3. Structural graph neighborhood units (`20_000 + neighbor_id`).
    for &nbr in graph_neighbors {
        let unit = 20_000_u32.saturating_add(nbr);
        let slot = units.entry(unit).or_insert(0);
        *slot = slot.saturating_add(750);
    }
    units
}

/// Builds a cryptographically pinned, 100% offline [`SparseIntegerReranker`]
/// bound to the exact repository position (`source_rcr_id`,
/// `source_forge_position_root`) and target slug.
///
/// # Errors
///
/// Returns [`CodecRefusal`] if canonical artifact digest encoding fails.
pub fn build_local_sparse_reranker(
    source_rcr_id: RepositoryCommitId,
    source_forge_position_root: Digest,
    target: AsciiSlug,
) -> Result<SparseIntegerReranker, CodecRefusal> {
    let mut dimension_weights_q16 = BTreeMap::new();
    for dim in 0..LOCAL_NGRAM_FEATURE_DIM {
        dimension_weights_q16.insert(dim, 65_536_i32);
    }
    let max_boost_q16 = SCORE_SCALE_Q16.saturating_mul(4);
    let artifact_digest = SparseIntegerReranker::canonical_artifact_digest(
        LOCAL_NGRAM_FEATURE_DIM,
        max_boost_q16,
        &dimension_weights_q16,
    )?;

    let mut gen_payload = Vec::new();
    gen_payload.extend_from_slice(source_rcr_id.as_internal_object_id().digest().as_bytes());
    gen_payload.extend_from_slice(source_forge_position_root.bytes().as_bytes());
    gen_payload.extend_from_slice(artifact_digest.bytes().as_bytes());
    let sem_obj_id = internal_object_id(
        IdentityDomain::Generation,
        LOCAL_SEMANTIC_SCHEMA,
        CANONICAL_CODEC_VERSION,
        &gen_payload,
    );
    let semantic_generation = GraphGenerationId::from_internal_object_id(sem_obj_id)?;

    let mut supported_targets = BTreeSet::new();
    supported_targets.insert(target);

    let manifest = SemanticArtifactManifest {
        artifact_id: AsciiSlug::from_static(LOCAL_NGRAM_ARTIFACT_ID),
        semantic_generation,
        source_rcr_id,
        source_forge_position_root,
        artifact_digest,
        license: AsciiSlug::from_static("licenseref-mit-openai-anthropic-rider"),
        supported_targets,
        source_uri: None,
        feature_dim: LOCAL_NGRAM_FEATURE_DIM,
        max_tokens: LOCAL_NGRAM_MAX_TOKENS,
    };
    Ok(SparseIntegerReranker::new(
        manifest,
        dimension_weights_q16,
        max_boost_q16,
    ))
}

/// Builds a pinned, canonical, permutation-invariant [`GraphRefinementInput`]
/// strictly over **pre-authorized** candidates (connecting candidates sharing a
/// directory prefix or overlapping semantic/symbol buckets).
///
/// Unauthorized repository files must NEVER be passed into this function.
///
/// # Errors
///
/// Returns [`CodecRefusal`] if canonical graph root hashing fails.
pub fn build_local_candidate_graph_input(
    source_rcr_id: RepositoryCommitId,
    source_forge_position_root: Digest,
    authorized_candidates: &[(&[u8], &SemanticFeatureVector)],
) -> Result<
    (
        GraphRefinementInput,
        BTreeMap<Vec<u8>, GraphNodeId>,
        BTreeMap<Vec<u8>, Vec<u32>>,
    ),
    CodecRefusal,
> {
    // Sort and deduplicate strictly by raw path bytes so vertex numbering and
    // edges are 100% invariant to input permutation.
    let mut sorted: BTreeMap<Vec<u8>, &SemanticFeatureVector> = BTreeMap::new();
    for &(path, feat) in authorized_candidates {
        sorted.entry(path.to_vec()).or_insert(feat);
    }

    let mut path_to_node: BTreeMap<Vec<u8>, GraphNodeId> = BTreeMap::new();
    let mut nodes: Vec<GraphNodeId> = Vec::with_capacity(sorted.len());
    let mut ordered_paths: Vec<(Vec<u8>, GraphNodeId, &SemanticFeatureVector)> =
        Vec::with_capacity(sorted.len());

    for (idx, (path, feat)) in sorted.into_iter().enumerate() {
        let id = GraphNodeId::new(u64::try_from(idx + 1).unwrap_or(u64::MAX));
        path_to_node.insert(path.clone(), id);
        nodes.push(id);
        ordered_paths.push((path, id, feat));
    }

    // Build deterministic undirected structural co-locality edges between
    // pre-authorized candidates sharing a parent directory or >= 2 feature buckets.
    let mut edge_set: BTreeSet<(u64, u64)> = BTreeSet::new();
    let mut neighbors_by_path: BTreeMap<Vec<u8>, Vec<u32>> = BTreeMap::new();
    let n = ordered_paths.len();
    for i in 0..n {
        let (ref pi, ni, fi) = ordered_paths[i];
        let dir_i = parent_dir(pi);
        for (pj, nj, fj) in &ordered_paths[(i + 1)..n] {
            let shared_dir = !dir_i.is_empty() && dir_i == parent_dir(pj);
            let shared_feats = fi
                .weights
                .keys()
                .filter(|k| fj.weights.contains_key(k))
                .take(2)
                .count();
            if shared_dir || shared_feats >= 2 {
                edge_set.insert((ni.get(), nj.get()));
                edge_set.insert((nj.get(), ni.get()));
                neighbors_by_path
                    .entry(pi.clone())
                    .or_default()
                    .push(u32::try_from(nj.get()).unwrap_or(u32::MAX));
                neighbors_by_path
                    .entry(pj.clone())
                    .or_default()
                    .push(u32::try_from(ni.get()).unwrap_or(u32::MAX));
            }
        }
    }

    let edges: Vec<GraphEdge> = edge_set
        .into_iter()
        .map(|(from, to)| GraphEdge::new(GraphNodeId::new(from), GraphNodeId::new(to), 1))
        .collect();
    let vertices_root = canonical_vertices_root(&nodes)?;
    let edges_root = canonical_edges_root(false, &edges)?;
    let parser_model_root =
        refinement_digest(b"fg032c-local-graph-parser-v1", b"deterministic-no-model")?;
    let manifest_root =
        refinement_digest(b"fg032c-local-graph-manifest-v1", &(n as u64).to_be_bytes())?;
    let resource_receipt_root =
        refinement_digest(b"fg032c-local-graph-resource-v1", &(n as u64).to_be_bytes())?;

    let view_id = GraphViewId::try_new(b"local-co-locality")?;
    let builder_profile = BuilderProfileId::try_new(b"fg032c-local-graph-v1")?;

    let generation = GraphGenerationBody::new(
        view_id,
        GraphSchemaId::new(SchemaFamily::from_static("code-graph"), 1, 0),
        GraphAuthorityClass::DeterministicDerived,
        GraphSourceStamp {
            source_rcr_id,
            source_forge_position_root,
            builder_profile,
            parser_model_root,
        },
        vertices_root,
        edges_root,
        manifest_root,
        resource_receipt_root.clone(),
        None,
    );

    let pagerank = PageRankConfig::new(20, 850_000);

    let input = GraphRefinementInput {
        generation,
        nodes,
        edges,
        directed: false,
        pagerank,
        weight: GraphRefinementWeight::default(),
        resource_receipt_root,
    };

    Ok((input, path_to_node, neighbors_by_path))
}

fn parent_dir(path: &[u8]) -> &[u8] {
    match path.iter().rposition(|&b| b == b'/') {
        Some(pos) => &path[..pos],
        None => b"",
    }
}

/// Builds a canonical section-8 [`StatisticalEvidenceBody`] binding population,
/// selection, sequence window, deterministic CUSUM regime, policy selection,
/// assumptions, and arithmetic fingerprint for local semantic reranking.
pub fn build_local_statistical_evidence(
    population: &str,
    selection: &str,
    candidate_count: usize,
    policy: PolicySelection,
) -> Option<StatisticalEvidenceBody> {
    let pop = AsciiSlug::try_new("population", population.as_bytes()).ok()?;
    let sel = AsciiSlug::try_new("selection", selection.as_bytes()).ok()?;
    let window = SequenceWindow::try_new(1, u64::try_from(candidate_count.max(1)).ok()?).ok()?;
    let mut cusum = Cusum::new(CusumConfig {
        target: 1_000,
        slack: 500,
        threshold: 100_000,
        max_deviation: 10_000,
        max_observations: u32::try_from(candidate_count.max(1)).unwrap_or(u32::MAX),
    })
    .ok()?;
    let _ = cusum.observe(1_000);
    let assumptions = AssumptionSet::try_new(vec![
        AsciiSlug::from_static("authorization-before-disclosure"),
        AsciiSlug::from_static("integer-q16-no-float"),
        AsciiSlug::from_static("offline-pure-rust-ngram"),
        AsciiSlug::from_static("single-immutable-generation-vector"),
    ])
    .ok()?;
    let raw = sha256_digest(REFINEMENT_ARITHMETIC_PROFILE.as_bytes());
    let fingerprint = Digest::new(
        DigestAlgorithmId::try_new(2).ok()?,
        DigestBytes::try_new(&raw).ok()?,
    );
    Some(StatisticalEvidenceBody {
        population: pop,
        selection: sel,
        window,
        regime: RegimeBinding::from_detector(1, &cusum),
        policy,
        assumptions,
        fingerprint,
    })
}
