#![forbid(unsafe_code)]

//! Layer-4 (`L4`) certified policy rewrite bridge connecting `fgit-policy` (`A13`),
//! `fgit-graph::leapfrog` (`A10`), and `fgit-evidence::galaxy_brain` (`A11`)
//! without introducing ANY `L2` crate dependency cycle (`frankengit-po3tr`).
//!
//! # Guarantees
//! - Every pushed-down [`TriePredicateFilter`] runs independent `O(|proof|)`
//!   [`verify_rewrite_certificate`] BEFORE touching any Leapfrog trie iterator.
//! - A forged, tampered, or budget-exhausted certificate fails closed immediately
//!   and falls back to executing the original unrewritten AST (`fallback_triggered = true`).
//! - Emits SHA-256-committed [`CardKind::RewriteCert`] Galaxy-Brain Transparency
//!   Cards across both SHA-1 and SHA-256 repositories (zero floats).

use core::fmt;
use std::collections::BTreeMap;

use fgit_evidence::galaxy_brain::{
    ArtifactGraphLinks, CardKind, CardScalar, GalaxyBrainCard, GalaxyBrainCardSpec,
    GalaxyBrainRefusal,
};
use fgit_graph::{ProvenancePolynomial, TriePredicateFilter};
pub use fgit_policy::{
    CertifiedRewriteMode, CertifiedRewriteOutcome, MAX_EGRAPH_NODES, MAX_PROOF_STEPS,
    MAX_SATURATION_ITERS, MAX_SATURATION_MS, PolicyAstRefusal, PolicyEvalEnv, PolicyQueryDecision,
    PolicyQueryExpr, RewriteCertRefusal, RewriteCertificate, RewriteRuleId, RewriteStep,
    SaturationConfig, optimize_and_certify, verify_rewrite_certificate,
};

use crate::graph_views::{CoordinationJoinReport, GraphViewRefusal, GraphViewRequest};
use crate::{NodeRequestContext, OneNode};

/// Typed refusal from the `L4` certified policy rewrite bridge.
#[derive(Debug)]
pub enum PolicyBridgeRefusal {
    /// Policy AST violated structural depth, node, operand, or token ceilings.
    InvalidAst(PolicyAstRefusal),
    /// Independent `O(|proof|)` certificate checker rejected the rewrite!
    ForgedRewriteCertificate(RewriteCertRefusal),
    /// Galaxy-Brain `rewrite_cert` card validation failed.
    GalaxyBrain(GalaxyBrainRefusal),
    /// Underlying `GRAPH-007` query refused.
    GraphView(GraphViewRefusal),
}

impl fmt::Display for PolicyBridgeRefusal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidAst(err) => write!(f, "policy bridge invalid AST: {err}"),
            Self::ForgedRewriteCertificate(err) => {
                write!(f, "policy bridge refused uncertified/forged rewrite: {err}")
            }
            Self::GalaxyBrain(err) => write!(f, "policy bridge galaxy-brain card refused: {err}"),
            Self::GraphView(err) => write!(f, "policy bridge graph view refused: {err}"),
        }
    }
}

impl std::error::Error for PolicyBridgeRefusal {}

impl From<PolicyAstRefusal> for PolicyBridgeRefusal {
    fn from(value: PolicyAstRefusal) -> Self {
        Self::InvalidAst(value)
    }
}

impl From<RewriteCertRefusal> for PolicyBridgeRefusal {
    fn from(value: RewriteCertRefusal) -> Self {
        Self::ForgedRewriteCertificate(value)
    }
}

impl From<GalaxyBrainRefusal> for PolicyBridgeRefusal {
    fn from(value: GalaxyBrainRefusal) -> Self {
        Self::GalaxyBrain(value)
    }
}

impl From<GraphViewRefusal> for PolicyBridgeRefusal {
    fn from(value: GraphViewRefusal) -> Self {
        Self::GraphView(value)
    }
}

/// Leapfrog [`TriePredicateFilter`] backed by an independently verified
/// [`RewriteCertificate`] (`frankengit-po3tr` × `frankengit-ltnen`).
pub struct CertifiedLeapfrogFilter<F>
where
    F: Fn(&[u32], &ProvenancePolynomial) -> PolicyEvalEnv,
{
    orig_ast: PolicyQueryExpr,
    active_ast: PolicyQueryExpr,
    certificate: RewriteCertificate,
    fallback_triggered: bool,
    env_mapper: F,
}

impl<F> CertifiedLeapfrogFilter<F>
where
    F: Fn(&[u32], &ProvenancePolynomial) -> PolicyEvalEnv,
{
    /// Strictly verifies `(orig_ast, opt_ast, cert)` in `O(|proof|)` BEFORE
    /// constructing the filter, returning `Err(ForgedRewriteCertificate)` on
    /// ANY mismatch, tampered hash, widened rule, or cost inflation!
    pub fn try_strict(
        orig_ast: PolicyQueryExpr,
        opt_ast: PolicyQueryExpr,
        certificate: RewriteCertificate,
        env_mapper: F,
    ) -> Result<Self, PolicyBridgeRefusal> {
        verify_rewrite_certificate(&orig_ast, &opt_ast, &certificate)?;
        let fallback_triggered = certificate.fallback_triggered;
        Ok(Self {
            orig_ast,
            active_ast: opt_ast,
            certificate,
            fallback_triggered,
            env_mapper,
        })
    }

    /// Fail-closed constructor: verifies `certificate`; if verification fails
    /// for ANY reason (e.g., forged or corrupted certificate), immediately
    /// discards `opt_ast` and executes `orig_ast` (`fallback_triggered = true`).
    #[must_use]
    pub fn new_fail_closed(
        orig_ast: PolicyQueryExpr,
        opt_ast: PolicyQueryExpr,
        certificate: RewriteCertificate,
        env_mapper: F,
    ) -> Self {
        match verify_rewrite_certificate(&orig_ast, &opt_ast, &certificate) {
            Ok(()) => {
                let fb = certificate.fallback_triggered;
                Self {
                    orig_ast,
                    active_ast: opt_ast,
                    certificate,
                    fallback_triggered: fb,
                    env_mapper,
                }
            }
            Err(_) => {
                let mut fb_cert = certificate;
                fb_cert.fallback_triggered = true;
                fb_cert.fallback_reason = Some("certificate_verification_failed");
                Self {
                    active_ast: orig_ast.clone(),
                    orig_ast,
                    certificate: fb_cert,
                    fallback_triggered: true,
                    env_mapper,
                }
            }
        }
    }

    /// Runs bounded e-graph saturation, independent verification, and binds
    /// the resulting certified filter for Leapfrog Triejoin (`A10`).
    pub fn from_policy_expr(
        orig_ast: &PolicyQueryExpr,
        mode: CertifiedRewriteMode,
        config: SaturationConfig,
        is_cancelled: &dyn Fn() -> bool,
        env_mapper: F,
    ) -> Result<Self, PolicyBridgeRefusal> {
        let outcome = optimize_and_certify(orig_ast, mode, config, is_cancelled)?;
        Ok(Self::new_fail_closed(
            outcome.orig_ast,
            outcome.opt_ast,
            outcome.certificate,
            env_mapper,
        ))
    }

    /// Returns `true` if certificate verification or saturation budget caused
    /// fail-closed fallback to the unrewritten original AST.
    #[must_use]
    pub const fn fallback_triggered(&self) -> bool {
        self.fallback_triggered
    }

    /// Active AST currently evaluated by this filter (`orig_ast` on fallback).
    #[must_use]
    pub const fn active_ast(&self) -> &PolicyQueryExpr {
        &self.active_ast
    }

    /// Original unrewritten AST.
    #[must_use]
    pub const fn orig_ast(&self) -> &PolicyQueryExpr {
        &self.orig_ast
    }

    /// Proof-carrying SHA-256 certificate bound to this filter.
    #[must_use]
    pub const fn certificate(&self) -> &RewriteCertificate {
        &self.certificate
    }
}

impl<F> TriePredicateFilter for CertifiedLeapfrogFilter<F>
where
    F: Fn(&[u32], &ProvenancePolynomial) -> PolicyEvalEnv,
{
    fn permits_tuple(&self, values: &[u32], provenance: &ProvenancePolynomial) -> bool {
        let env = (self.env_mapper)(values, provenance);
        self.active_ast.evaluate(&env).is_allow()
    }
}

/// Builds a SHA-256-committed [`CardKind::RewriteCert`] Galaxy-Brain
/// Transparency Card (`A11` × `A13`) for a [`RewriteCertificate`].
pub fn build_rewrite_cert_galaxy_brain_card(
    cert: &RewriteCertificate,
    evidence_links: ArtifactGraphLinks,
) -> Result<GalaxyBrainCard, GalaxyBrainRefusal> {
    let cost_saved = cert.orig_cost.saturating_sub(cert.opt_cost);
    let mut values: BTreeMap<String, CardScalar> = BTreeMap::new();
    values.insert(
        "orig_cost".to_owned(),
        CardScalar::Unsigned(u128::from(cert.orig_cost)),
    );
    values.insert(
        "opt_cost".to_owned(),
        CardScalar::Unsigned(u128::from(cert.opt_cost)),
    );
    values.insert(
        "cost_saved".to_owned(),
        CardScalar::Unsigned(u128::from(cost_saved)),
    );
    values.insert(
        "proof_steps".to_owned(),
        CardScalar::Unsigned(cert.steps.len() as u128),
    );
    values.insert(
        "egraph_nodes".to_owned(),
        CardScalar::Unsigned(cert.egraph_nodes as u128),
    );
    values.insert(
        "iterations".to_owned(),
        CardScalar::Unsigned(cert.iterations as u128),
    );
    values.insert(
        "fallback_triggered".to_owned(),
        CardScalar::Bool(cert.fallback_triggered),
    );
    values.insert(
        "rewrite_cert_hash".to_owned(),
        CardScalar::Text(cert.cert_hash_hex()),
    );
    values.insert(
        "orig_ast_hash".to_owned(),
        CardScalar::Text(cert.orig_ast_hash_hex()),
    );
    values.insert(
        "opt_ast_hash".to_owned(),
        CardScalar::Text(cert.opt_ast_hash_hex()),
    );

    let substituted = format!(
        "cost({}) -> cost({}) in {} sound steps (nodes={}, iters={}, fallback={}, sigma={}..)",
        cert.orig_cost,
        cert.opt_cost,
        cert.steps.len(),
        cert.egraph_nodes,
        cert.iterations,
        cert.fallback_triggered,
        &cert.cert_hash_hex()[..16],
    );

    GalaxyBrainCard::build(GalaxyBrainCardSpec {
        card_kind: CardKind::RewriteCert,
        title: "Certified Policy & Query Rewrite Certificate".to_owned(),
        equation: CardKind::RewriteCert.default_equation().to_owned(),
        substituted,
        values,
        intuition: "Bounded pure-Rust e-graph equality saturation simplifies authorization predicates using only audited lattice/Boolean/epoch/pushdown rules, and an independent O(|proof|) checker replays every SHA-256-chained step before execution.".to_owned(),
        assumptions: vec![
            "All 19 rewrite rules belong to the closed audited sound rule table (zero Deny->Allow widening).".to_owned(),
            "Bounded saturation enforces <=4096 e-nodes, <=16 iterations, and cooperative cancellation.".to_owned(),
            "Independent O(|proof|) replay verifies SHA-256 hash chain and monotonic cost before execution.".to_owned(),
        ],
        counterfactual: "Any forged rule step, hash-chain mismatch, cost inflation, or saturation budget overrun triggers immediate fail-closed fallback to the original unrewritten AST.".to_owned(),
        evidence_links,
    })
}

/// Combined result of running a certified `fgit-policy` predicate over `GRAPH-007`
/// Leapfrog Triejoin (`A13` × `A10` × `A11`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CertifiedGraph007JoinOutcome {
    pub join_report: CoordinationJoinReport,
    pub certificate: RewriteCertificate,
    pub fallback_triggered: bool,
    pub galaxy_brain_card: GalaxyBrainCard,
}

impl OneNode {
    /// Executes a `GRAPH-007` coordination join (`A10`) guarded by a
    /// proof-carrying certified `fgit-policy` predicate (`A13`), emitting an
    /// authenticated [`CardKind::RewriteCert`] Galaxy-Brain card (`A11`).
    pub async fn query_graph_007_with_certified_policy_in<F>(
        &self,
        request: &NodeRequestContext,
        query: &GraphViewRequest,
        policy_expr: &PolicyQueryExpr,
        rewrite_mode: CertifiedRewriteMode,
        saturation_config: SaturationConfig,
        evidence_links: ArtifactGraphLinks,
        env_mapper: F,
    ) -> Result<CertifiedGraph007JoinOutcome, PolicyBridgeRefusal>
    where
        F: Fn(&[u32], &ProvenancePolynomial) -> PolicyEvalEnv,
    {
        let filter = CertifiedLeapfrogFilter::from_policy_expr(
            policy_expr,
            rewrite_mode,
            saturation_config,
            &|| {
                matches!(
                    crate::checkpoint_pack_context(request.authority()),
                    crate::PackContextCheckpoint::Stopped { .. }
                )
            },
            env_mapper,
        )?;
        let join_report = self
            .query_graph_007_coordination_joins_with_filter_in(request, query, &filter)
            .await?;
        let galaxy_brain_card =
            build_rewrite_cert_galaxy_brain_card(filter.certificate(), evidence_links)?;
        Ok(CertifiedGraph007JoinOutcome {
            join_report,
            certificate: filter.certificate().clone(),
            fallback_triggered: filter.fallback_triggered(),
            galaxy_brain_card,
        })
    }
}
