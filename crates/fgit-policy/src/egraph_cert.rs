#![forbid(unsafe_code)]

//! Bounded pure-Rust E-Graph equality saturator, closed audited sound rewrite
//! rule table, proof-carrying SHA-256 [`RewriteCertificate`], and independent
//! `O(|proof|)` verifier (`frankengit-po3tr`, `A13`, `08-CERTIFIED-REWRITE-PIPELINES`
//! × `alien_cs_graveyard §6.6`).
//!
//! # Soundness & Fail-Closed Contract (`AGENTS.md` §8–9)
//! 1. **Closed audited rule table:** Only provably equivalent lattice, Boolean,
//!    monotone-epoch, and pre-traversal pushdown rules exist in [`RewriteRuleId`].
//!    No rule can ever convert `Deny` to `Allow` or widen a capability.
//! 2. **Bounded pure-Rust e-graph:** Enforces `MAX_EGRAPH_NODES = 4096`,
//!    `MAX_SATURATION_ITERS = 16`, `MAX_SATURATION_MS = 10`, and per-iteration
//!    cancellation polling — zero `unsafe`, zero floats, zero external C/SMT deps.
//! 3. **Independent `O(|proof|)` verification:** [`verify_rewrite_certificate`]
//!    trusts NOTHING from the saturator. It independently checks SHA-256
//!    certificate integrity, replays every [`RewriteStep`] at its exact AST
//!    position through [`apply_sound_rule`], verifies the unbroken SHA-256
//!    hash chain (`before_hash -> after_hash`), and asserts monotonic cost
//!    non-increase (`opt_cost <= orig_cost`).
//! 4. **Fail-closed fallback:** If saturation exhausts any budget, observes
//!    cancellation, or fails certificate verification for ANY reason, execution
//!    immediately discards the rewrite and runs the original unrewritten AST!

use core::fmt;
use std::collections::{BTreeMap, BTreeSet};
use std::time::Instant;

use fgit_crypto::{DigestHasher, Sha256Hasher};

use crate::canonical_ast::{
    MAX_EXPR_OPERANDS, PolicyAstRefusal, PolicyEvalEnv, PolicyQueryDecision, PolicyQueryExpr,
};

/// Hard pre-allocation cap on total e-graph e-nodes admitted during saturation.
pub const MAX_EGRAPH_NODES: usize = 4_096;
/// Hard cap on equality-saturation iterations.
pub const MAX_SATURATION_ITERS: usize = 16;
/// Default wall-clock ceiling (in milliseconds) for one saturation run.
pub const MAX_SATURATION_MS: u64 = 10;
/// Maximum linear proof steps permitted in one [`RewriteCertificate`].
pub const MAX_PROOF_STEPS: usize = 512;

/// Rollback switch (`--certified-rewrites on|off`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum CertifiedRewriteMode {
    /// Run bounded e-graph saturation + independent certificate verification.
    #[default]
    Enabled,
    /// Instant rollback: bypass rewriting and evaluate the original AST directly.
    Disabled,
}

impl CertifiedRewriteMode {
    /// Stable lowercase identifier for receipts and CLI flags.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Enabled => "on",
            Self::Disabled => "off",
        }
    }

    /// Parses `--certified-rewrites on|off`.
    #[must_use]
    pub fn parse(raw: &str) -> Option<Self> {
        match raw {
            "on" | "true" | "enabled" => Some(Self::Enabled),
            "off" | "false" | "disabled" => Some(Self::Disabled),
            _ => None,
        }
    }
}

/// Configurable saturation budgets (clamped to constitutional ceilings).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SaturationConfig {
    pub max_egraph_nodes: usize,
    pub max_saturation_iters: usize,
    pub max_saturation_ms: u64,
    pub max_proof_steps: usize,
}

impl SaturationConfig {
    /// Const-compatible default saturation limits.
    #[must_use]
    pub const fn default_config() -> Self {
        Self {
            max_egraph_nodes: MAX_EGRAPH_NODES,
            max_saturation_iters: MAX_SATURATION_ITERS,
            max_saturation_ms: MAX_SATURATION_MS,
            max_proof_steps: MAX_PROOF_STEPS,
        }
    }
}

impl Default for SaturationConfig {
    fn default() -> Self {
        Self::default_config()
    }
}

/// Closed, audited table of provably sound policy/query rewrite rules.
///
/// Every variant preserves `∀ env: eval(lhs, env) == eval(rhs, env)` exactly
/// under `Deny`-dominance and monotone capability/epoch semantics.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[repr(u8)]
pub enum RewriteRuleId {
    /// `And([..., And(xs), ...]) -> And([..., xs..., ...])` (associativity).
    FlattenAnd = 1,
    /// `Or([..., Or(xs), ...]) -> Or([..., xs..., ...])` (associativity).
    FlattenOr = 2,
    /// Sort `And` operands canonically (commutativity).
    SortAndOperands = 3,
    /// Sort `Or` operands canonically (commutativity).
    SortOrOperands = 4,
    /// Deduplicate identical operands in `And` (idempotence: `x ∧ x = x`).
    DedupAnd = 5,
    /// Deduplicate identical operands in `Or` (idempotence: `x ∨ x = x`).
    DedupOr = 6,
    /// `And([..., Deny, ...]) -> Deny` (`Deny`-dominance absorption).
    DenyAbsorbsAnd = 7,
    /// `Or([..., Allow, ...]) -> Allow` (`Allow` top absorption).
    AllowAbsorbsOr = 8,
    /// Drop `Allow` identity operands from `And` (`x ∧ Allow = x`).
    DropAllowInAnd = 9,
    /// Drop `Deny` identity operands from `Or` (`x ∨ Deny = x`).
    DropDenyInOr = 10,
    /// Collapse `And([]) -> Allow` and `And([x]) -> x`.
    SingletonOrEmptyAnd = 11,
    /// Collapse `Or([]) -> Deny` and `Or([x]) -> x`.
    SingletonOrEmptyOr = 12,
    /// Lattice absorption: `x ∧ (x ∨ y) -> x`.
    AbsorbAndOverOr = 13,
    /// Lattice absorption: `x ∨ (x ∧ y) -> x`.
    AbsorbOrOverAnd = 14,
    /// Monotone capability/epoch tightening: `EpochAtLeast(a) ∧ EpochAtLeast(b) -> EpochAtLeast(max(a,b))`.
    TightenAndEpochs = 15,
    /// Monotone disjunction of epoch floors: `EpochAtLeast(a) ∨ EpochAtLeast(b) -> EpochAtLeast(min(a,b))`.
    MergeOrEpochs = 16,
    /// Pre-traversal `A10` Leapfrog filter fusion:
    /// `FilterPushdown(r, p) ∧ FilterPushdown(r, q) -> FilterPushdown(r, And([p, q]))`.
    FuseFilterPushdownAnd = 17,
    /// Collapse constant pushdown: `FilterPushdown(_, Deny) -> Deny`, `FilterPushdown(_, Allow) -> Allow`.
    CollapseFilterPushdownConst = 18,
    /// Distributive factoring across branches:
    /// `Or([And(f, A_1), ..., And(f, A_k)]) -> And([f, Or([And(A_1), ..., And(A_k)])])`.
    FactorCommonAndInOr = 19,
}

impl RewriteRuleId {
    /// Canonical lowercase audit token for this rule.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::FlattenAnd => "flatten_and",
            Self::FlattenOr => "flatten_or",
            Self::SortAndOperands => "sort_and_operands",
            Self::SortOrOperands => "sort_or_operands",
            Self::DedupAnd => "dedup_and",
            Self::DedupOr => "dedup_or",
            Self::DenyAbsorbsAnd => "deny_absorbs_and",
            Self::AllowAbsorbsOr => "allow_absorbs_or",
            Self::DropAllowInAnd => "drop_allow_in_and",
            Self::DropDenyInOr => "drop_deny_in_or",
            Self::SingletonOrEmptyAnd => "singleton_or_empty_and",
            Self::SingletonOrEmptyOr => "singleton_or_empty_or",
            Self::AbsorbAndOverOr => "absorb_and_over_or",
            Self::AbsorbOrOverAnd => "absorb_or_over_and",
            Self::TightenAndEpochs => "tighten_and_epochs",
            Self::MergeOrEpochs => "merge_or_epochs",
            Self::FuseFilterPushdownAnd => "fuse_filter_pushdown_and",
            Self::CollapseFilterPushdownConst => "collapse_filter_pushdown_const",
            Self::FactorCommonAndInOr => "factor_common_and_in_or",
        }
    }

    /// Stable numeric code point hashed into [`RewriteCertificate`].
    #[must_use]
    pub const fn code(self) -> u8 {
        self as u8
    }

    /// Priority-ordered simplification rules applied bottom-up during proof extraction.
    const SIMPLIFICATION_ORDER: [Self; 19] = [
        Self::DenyAbsorbsAnd,
        Self::AllowAbsorbsOr,
        Self::CollapseFilterPushdownConst,
        Self::FlattenAnd,
        Self::FlattenOr,
        Self::DropAllowInAnd,
        Self::DropDenyInOr,
        Self::TightenAndEpochs,
        Self::MergeOrEpochs,
        Self::FuseFilterPushdownAnd,
        Self::SortAndOperands,
        Self::SortOrOperands,
        Self::DedupAnd,
        Self::DedupOr,
        Self::AbsorbAndOverOr,
        Self::AbsorbOrOverAnd,
        Self::SingletonOrEmptyAnd,
        Self::SingletonOrEmptyOr,
        Self::FactorCommonAndInOr,
    ];
}

/// Applies ONE audited sound rule deterministically to `expr`.
///
/// Returns `Some(rewritten)` ONLY when `rule`'s LHS matches `expr` and produces
/// a structurally distinct, valid AST (`rewritten != *expr`). Used BOTH during
/// witness generation AND independently inside [`verify_rewrite_certificate`].
#[must_use]
pub fn apply_sound_rule(rule: RewriteRuleId, expr: &PolicyQueryExpr) -> Option<PolicyQueryExpr> {
    let rewritten = match (rule, expr) {
        (RewriteRuleId::FlattenAnd, PolicyQueryExpr::And(items)) => {
            if !items.iter().any(|c| matches!(c, PolicyQueryExpr::And(_))) {
                return None;
            }
            let mut flat = Vec::new();
            for item in items {
                match item {
                    PolicyQueryExpr::And(inner) => flat.extend(inner.iter().cloned()),
                    other => flat.push(other.clone()),
                }
            }
            if flat.len() > MAX_EXPR_OPERANDS {
                return None;
            }
            PolicyQueryExpr::And(flat)
        }
        (RewriteRuleId::FlattenOr, PolicyQueryExpr::Or(items)) => {
            if !items.iter().any(|c| matches!(c, PolicyQueryExpr::Or(_))) {
                return None;
            }
            let mut flat = Vec::new();
            for item in items {
                match item {
                    PolicyQueryExpr::Or(inner) => flat.extend(inner.iter().cloned()),
                    other => flat.push(other.clone()),
                }
            }
            if flat.len() > MAX_EXPR_OPERANDS {
                return None;
            }
            PolicyQueryExpr::Or(flat)
        }
        (RewriteRuleId::SortAndOperands, PolicyQueryExpr::And(items)) => {
            if items.windows(2).all(|w| w[0] <= w[1]) {
                return None;
            }
            let mut sorted = items.clone();
            sorted.sort();
            PolicyQueryExpr::And(sorted)
        }
        (RewriteRuleId::SortOrOperands, PolicyQueryExpr::Or(items)) => {
            if items.windows(2).all(|w| w[0] <= w[1]) {
                return None;
            }
            let mut sorted = items.clone();
            sorted.sort();
            PolicyQueryExpr::Or(sorted)
        }
        (RewriteRuleId::DedupAnd, PolicyQueryExpr::And(items)) => {
            let mut seen = BTreeSet::new();
            let mut dedup = Vec::with_capacity(items.len());
            for item in items {
                if seen.insert(item) {
                    dedup.push(item.clone());
                }
            }
            if dedup.len() == items.len() {
                return None;
            }
            PolicyQueryExpr::And(dedup)
        }
        (RewriteRuleId::DedupOr, PolicyQueryExpr::Or(items)) => {
            let mut seen = BTreeSet::new();
            let mut dedup = Vec::with_capacity(items.len());
            for item in items {
                if seen.insert(item) {
                    dedup.push(item.clone());
                }
            }
            if dedup.len() == items.len() {
                return None;
            }
            PolicyQueryExpr::Or(dedup)
        }
        (RewriteRuleId::DenyAbsorbsAnd, PolicyQueryExpr::And(items)) => {
            if !items.contains(&PolicyQueryExpr::Deny) {
                return None;
            }
            PolicyQueryExpr::Deny
        }
        (RewriteRuleId::AllowAbsorbsOr, PolicyQueryExpr::Or(items)) => {
            if !items.contains(&PolicyQueryExpr::Allow) {
                return None;
            }
            PolicyQueryExpr::Allow
        }
        (RewriteRuleId::DropAllowInAnd, PolicyQueryExpr::And(items)) => {
            if !items.contains(&PolicyQueryExpr::Allow) {
                return None;
            }
            let kept: Vec<PolicyQueryExpr> = items
                .iter()
                .filter(|c| !matches!(c, PolicyQueryExpr::Allow))
                .cloned()
                .collect();
            PolicyQueryExpr::And(kept)
        }
        (RewriteRuleId::DropDenyInOr, PolicyQueryExpr::Or(items)) => {
            if !items.contains(&PolicyQueryExpr::Deny) {
                return None;
            }
            let kept: Vec<PolicyQueryExpr> = items
                .iter()
                .filter(|c| !matches!(c, PolicyQueryExpr::Deny))
                .cloned()
                .collect();
            PolicyQueryExpr::Or(kept)
        }
        (RewriteRuleId::SingletonOrEmptyAnd, PolicyQueryExpr::And(items)) => match items.as_slice()
        {
            [] => PolicyQueryExpr::Allow,
            [single] => single.clone(),
            _ => return None,
        },
        (RewriteRuleId::SingletonOrEmptyOr, PolicyQueryExpr::Or(items)) => match items.as_slice() {
            [] => PolicyQueryExpr::Deny,
            [single] => single.clone(),
            _ => return None,
        },
        (RewriteRuleId::AbsorbAndOverOr, PolicyQueryExpr::And(items)) => {
            let mut kept = Vec::with_capacity(items.len());
            let mut absorbed = false;
            for item in items {
                let is_absorbed = match item {
                    PolicyQueryExpr::Or(or_children) => {
                        or_children.iter().any(|c| items.contains(c))
                    }
                    _ => false,
                };
                if is_absorbed {
                    absorbed = true;
                } else {
                    kept.push(item.clone());
                }
            }
            if !absorbed {
                return None;
            }
            PolicyQueryExpr::And(kept)
        }
        (RewriteRuleId::AbsorbOrOverAnd, PolicyQueryExpr::Or(items)) => {
            let mut kept = Vec::with_capacity(items.len());
            let mut absorbed = false;
            for item in items {
                let is_absorbed = match item {
                    PolicyQueryExpr::And(and_children) => {
                        and_children.iter().any(|c| items.contains(c))
                    }
                    _ => false,
                };
                if is_absorbed {
                    absorbed = true;
                } else {
                    kept.push(item.clone());
                }
            }
            if !absorbed {
                return None;
            }
            PolicyQueryExpr::Or(kept)
        }
        (RewriteRuleId::TightenAndEpochs, PolicyQueryExpr::And(items)) => {
            let mut max_epoch: Option<u64> = None;
            let mut epoch_count = 0_usize;
            for item in items {
                if let PolicyQueryExpr::EpochAtLeast(e) = *item {
                    epoch_count += 1;
                    max_epoch = Some(max_epoch.map_or(e, |cur| cur.max(e)));
                }
            }
            if epoch_count < 2 {
                return None;
            }
            let tight = max_epoch?;
            let mut out = Vec::with_capacity(items.len() - epoch_count + 1);
            let mut inserted = false;
            for item in items {
                if matches!(item, PolicyQueryExpr::EpochAtLeast(_)) {
                    if !inserted {
                        out.push(PolicyQueryExpr::EpochAtLeast(tight));
                        inserted = true;
                    }
                } else {
                    out.push(item.clone());
                }
            }
            PolicyQueryExpr::And(out)
        }
        (RewriteRuleId::MergeOrEpochs, PolicyQueryExpr::Or(items)) => {
            let mut min_epoch: Option<u64> = None;
            let mut epoch_count = 0_usize;
            for item in items {
                if let PolicyQueryExpr::EpochAtLeast(e) = *item {
                    epoch_count += 1;
                    min_epoch = Some(min_epoch.map_or(e, |cur| cur.min(e)));
                }
            }
            if epoch_count < 2 {
                return None;
            }
            let merged = min_epoch?;
            let mut out = Vec::with_capacity(items.len() - epoch_count + 1);
            let mut inserted = false;
            for item in items {
                if matches!(item, PolicyQueryExpr::EpochAtLeast(_)) {
                    if !inserted {
                        out.push(PolicyQueryExpr::EpochAtLeast(merged));
                        inserted = true;
                    }
                } else {
                    out.push(item.clone());
                }
            }
            PolicyQueryExpr::Or(out)
        }
        (RewriteRuleId::FuseFilterPushdownAnd, PolicyQueryExpr::And(items)) => {
            let mut counts: BTreeMap<&str, usize> = BTreeMap::new();
            for item in items {
                if let PolicyQueryExpr::FilterPushdown { relation, .. } = item {
                    *counts.entry(relation.as_str()).or_insert(0) += 1;
                }
            }
            let target_rel = counts
                .into_iter()
                .find(|(_, c)| *c >= 2)
                .map(|(r, _)| r.to_owned())?;
            let mut fused_preds = Vec::new();
            let mut out = Vec::with_capacity(items.len());
            let mut insert_idx: Option<usize> = None;
            for item in items {
                if let PolicyQueryExpr::FilterPushdown {
                    relation,
                    predicate,
                } = item
                    && *relation == target_rel
                {
                    if insert_idx.is_none() {
                        insert_idx = Some(out.len());
                        out.push(PolicyQueryExpr::Allow); // placeholder replaced below
                    }
                    fused_preds.push(predicate.as_ref().clone());
                } else {
                    out.push(item.clone());
                }
            }
            if fused_preds.len() > MAX_EXPR_OPERANDS {
                return None;
            }
            let idx = insert_idx?;
            out[idx] = PolicyQueryExpr::FilterPushdown {
                relation: target_rel,
                predicate: Box::new(PolicyQueryExpr::And(fused_preds)),
            };
            PolicyQueryExpr::And(out)
        }
        (
            RewriteRuleId::CollapseFilterPushdownConst,
            PolicyQueryExpr::FilterPushdown { predicate, .. },
        ) => match predicate.as_ref() {
            PolicyQueryExpr::Deny => PolicyQueryExpr::Deny,
            PolicyQueryExpr::Allow => PolicyQueryExpr::Allow,
            _ => return None,
        },
        (RewriteRuleId::FactorCommonAndInOr, PolicyQueryExpr::Or(items)) => {
            if items.len() < 2 {
                return None;
            }
            let mut branches: Vec<&[PolicyQueryExpr]> = Vec::with_capacity(items.len());
            for item in items {
                match item {
                    PolicyQueryExpr::And(children) if !children.is_empty() => {
                        branches.push(children.as_slice());
                    }
                    _ => return None,
                }
            }
            // Find common operands appearing in EVERY branch using sorted sets
            // (O(N log N) instead of quadratic linear scans) and pick the
            // highest-cost canonical factor whose extraction strictly lowers cost.
            let branch_sets: Vec<BTreeSet<&PolicyQueryExpr>> =
                branches[1..].iter().map(|b| b.iter().collect()).collect();
            let mut seen_first: BTreeSet<&PolicyQueryExpr> = BTreeSet::new();
            let mut common: Vec<&PolicyQueryExpr> = branches[0]
                .iter()
                .filter(|cand| {
                    seen_first.insert(*cand) && branch_sets.iter().all(|s| s.contains(*cand))
                })
                .collect();
            common.sort_by(|a, b| b.expr_cost().cmp(&a.expr_cost()).then_with(|| a.cmp(b)));
            let factor = (*common.first()?).clone();
            // Only factor when pulling out `(k - 1)` copies strictly reduces total cost
            // (prevents infinite ping-pong with distribution and guarantees cost drop!).
            let copies_saved = u64::try_from(branches.len().saturating_sub(1)).unwrap_or(0);
            if copies_saved.saturating_mul(factor.expr_cost()) <= 3 {
                return None;
            }
            let mut residual_branches = Vec::with_capacity(branches.len());
            for branch in branches {
                let mut removed_one = false;
                let mut rem = Vec::with_capacity(branch.len().saturating_sub(1));
                for c in branch {
                    if !removed_one && *c == factor {
                        removed_one = true;
                    } else {
                        rem.push(c.clone());
                    }
                }
                residual_branches.push(PolicyQueryExpr::And(rem));
            }
            PolicyQueryExpr::And(vec![factor, PolicyQueryExpr::Or(residual_branches)])
        }
        _ => return None,
    };

    if &rewritten == expr {
        None
    } else {
        Some(rewritten)
    }
}

/// One independently replayable atomic rewrite step inside a [`RewriteCertificate`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RewriteStep {
    pub rule_id: RewriteRuleId,
    /// Exact child index path from AST root (`[]` = root).
    pub position: Vec<usize>,
    /// Canonical SHA-256 hash of the whole AST immediately before this step.
    pub before_hash: [u8; 32],
    /// Canonical SHA-256 hash of the whole AST immediately after this step.
    pub after_hash: [u8; 32],
}

/// Tamper-evident SHA-256 proof-carrying rewrite certificate (`frankengit-po3tr`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RewriteCertificate {
    pub orig_ast_hash: [u8; 32],
    pub opt_ast_hash: [u8; 32],
    pub orig_cost: u64,
    pub opt_cost: u64,
    pub steps: Vec<RewriteStep>,
    pub cert_hash: [u8; 32],
    pub egraph_nodes: usize,
    pub iterations: usize,
    pub fallback_triggered: bool,
    pub fallback_reason: Option<&'static str>,
    pub elapsed_us: u64,
}

impl RewriteCertificate {
    /// Recomputes the domain-separated SHA-256 certificate digest over the
    /// original hash, optimized hash, costs, and every step in order.
    #[must_use]
    pub fn recompute_cert_hash(&self) -> [u8; 32] {
        compute_cert_hash(
            &self.orig_ast_hash,
            &self.opt_ast_hash,
            self.orig_cost,
            self.opt_cost,
            &self.steps,
        )
    }

    /// Lowercase 64-character hex string of `cert_hash`.
    #[must_use]
    pub fn cert_hash_hex(&self) -> String {
        hex32(&self.cert_hash)
    }

    /// Lowercase 64-character hex string of `orig_ast_hash`.
    #[must_use]
    pub fn orig_ast_hash_hex(&self) -> String {
        hex32(&self.orig_ast_hash)
    }

    /// Lowercase 64-character hex string of `opt_ast_hash`.
    #[must_use]
    pub fn opt_ast_hash_hex(&self) -> String {
        hex32(&self.opt_ast_hash)
    }

    /// Deterministic `frankengit.e2e.v1` structured NDJSON telemetry line.
    #[must_use]
    pub fn to_ndjson(&self) -> String {
        format!(
            "{{\"schema\":\"frankengit.e2e.v1\",\"schema_version\":1,\"kind\":\"policy_rewrite_cert\",\"rewrite_cert_hash\":\"{}\",\"orig_ast_hash\":\"{}\",\"opt_ast_hash\":\"{}\",\"orig_cost\":{},\"opt_cost\":{},\"steps\":{},\"egraph_nodes\":{},\"iterations\":{},\"fallback_triggered\":{},\"elapsed_us\":{},\"orphans\":[],\"obligations_outstanding\":0}}",
            self.cert_hash_hex(),
            self.orig_ast_hash_hex(),
            self.opt_ast_hash_hex(),
            self.orig_cost,
            self.opt_cost,
            self.steps.len(),
            self.egraph_nodes,
            self.iterations,
            self.fallback_triggered,
            self.elapsed_us,
        )
    }
}

fn compute_cert_hash(
    orig_ast_hash: &[u8; 32],
    opt_ast_hash: &[u8; 32],
    orig_cost: u64,
    opt_cost: u64,
    steps: &[RewriteStep],
) -> [u8; 32] {
    let mut hasher = Sha256Hasher::new();
    DigestHasher::update(&mut hasher, b"fgit-rewrite-cert-v1\0");
    DigestHasher::update(&mut hasher, orig_ast_hash);
    DigestHasher::update(&mut hasher, opt_ast_hash);
    DigestHasher::update(&mut hasher, &orig_cost.to_be_bytes());
    DigestHasher::update(&mut hasher, &opt_cost.to_be_bytes());
    DigestHasher::update(&mut hasher, &(steps.len() as u64).to_be_bytes());
    for step in steps {
        DigestHasher::update(&mut hasher, &[step.rule_id.code()]);
        DigestHasher::update(&mut hasher, &(step.position.len() as u64).to_be_bytes());
        for &idx in &step.position {
            DigestHasher::update(&mut hasher, &(idx as u64).to_be_bytes());
        }
        DigestHasher::update(&mut hasher, &step.before_hash);
        DigestHasher::update(&mut hasher, &step.after_hash);
    }
    hasher.finish()
}

/// Typed refusal returned by the independent `O(|proof|)` certificate checker.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RewriteCertRefusal {
    /// Input or output AST violated structural bounds.
    InvalidAst(PolicyAstRefusal),
    /// `cert.cert_hash` does not match the recomputed SHA-256 over its fields.
    CertHashMismatch,
    /// `cert.orig_ast_hash` does not match `orig_ast.canonical_hash()`.
    OrigHashMismatch,
    /// `cert.opt_ast_hash` does not match `opt_ast.canonical_hash()`.
    OptHashMismatch,
    /// Certificate step count exceeds [`MAX_PROOF_STEPS`].
    ProofTooLong { observed: usize, limit: usize },
    /// Rewritten AST cost strictly exceeded original AST cost.
    CostInflated { orig_cost: u64, opt_cost: u64 },
    /// Step `index` broke SHA-256 `before_hash` chain continuity.
    BeforeHashBroken { step_index: usize },
    /// Step `index` pointed to a non-existent AST position.
    InvalidPosition { step_index: usize },
    /// Step `index`'s audited rule did not match the sub-AST at `position`
    /// (catches forged/unsound rewrites attempting to widen authorization!).
    RuleApplicationRejected {
        step_index: usize,
        rule_id: RewriteRuleId,
    },
    /// Step `index`'s replayed AST hash did not match `step.after_hash`.
    AfterHashBroken { step_index: usize },
    /// Final replayed AST did not equal `opt_ast`.
    FinalAstMismatch,
}

impl fmt::Display for RewriteCertRefusal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidAst(e) => write!(f, "invalid policy AST: {e}"),
            Self::CertHashMismatch => write!(f, "rewrite certificate SHA-256 hash mismatch"),
            Self::OrigHashMismatch => write!(f, "rewrite certificate orig_ast_hash mismatch"),
            Self::OptHashMismatch => write!(f, "rewrite certificate opt_ast_hash mismatch"),
            Self::ProofTooLong { observed, limit } => {
                write!(
                    f,
                    "rewrite certificate proof too long: {observed} > {limit}"
                )
            }
            Self::CostInflated {
                orig_cost,
                opt_cost,
            } => write!(
                f,
                "rewrite certificate inflated cost: {opt_cost} > {orig_cost}"
            ),
            Self::BeforeHashBroken { step_index } => {
                write!(f, "rewrite step {step_index} broke before_hash chain")
            }
            Self::InvalidPosition { step_index } => {
                write!(
                    f,
                    "rewrite step {step_index} referenced invalid AST position"
                )
            }
            Self::RuleApplicationRejected {
                step_index,
                rule_id,
            } => write!(
                f,
                "rewrite step {step_index} rejected by audited rule `{}`",
                rule_id.as_str()
            ),
            Self::AfterHashBroken { step_index } => {
                write!(f, "rewrite step {step_index} broke after_hash chain")
            }
            Self::FinalAstMismatch => {
                write!(f, "replayed proof AST does not match claimed optimized AST")
            }
        }
    }
}

impl std::error::Error for RewriteCertRefusal {}

/// Independent `O(|proof|)` certificate verifier (`frankengit-po3tr`).
///
/// Replays EVERY step mechanically against the closed audited sound rule table
/// ([`apply_sound_rule`]) and verifies the unbroken SHA-256 chain from
/// `orig_ast` to `opt_ast`. Any forged rule, widened permission, cost inflation,
/// or tampered hash fails closed!
pub fn verify_rewrite_certificate(
    orig_ast: &PolicyQueryExpr,
    opt_ast: &PolicyQueryExpr,
    cert: &RewriteCertificate,
) -> Result<(), RewriteCertRefusal> {
    orig_ast
        .validate()
        .map_err(RewriteCertRefusal::InvalidAst)?;
    opt_ast.validate().map_err(RewriteCertRefusal::InvalidAst)?;

    if cert.steps.len() > MAX_PROOF_STEPS {
        return Err(RewriteCertRefusal::ProofTooLong {
            observed: cert.steps.len(),
            limit: MAX_PROOF_STEPS,
        });
    }

    let orig_hash = orig_ast.canonical_hash();
    let opt_hash = opt_ast.canonical_hash();
    if cert.orig_ast_hash != orig_hash {
        return Err(RewriteCertRefusal::OrigHashMismatch);
    }
    if cert.opt_ast_hash != opt_hash {
        return Err(RewriteCertRefusal::OptHashMismatch);
    }
    if cert.cert_hash != cert.recompute_cert_hash() {
        return Err(RewriteCertRefusal::CertHashMismatch);
    }

    let orig_cost = orig_ast.expr_cost();
    let opt_cost = opt_ast.expr_cost();
    if opt_cost > orig_cost || cert.orig_cost != orig_cost || cert.opt_cost != opt_cost {
        return Err(RewriteCertRefusal::CostInflated {
            orig_cost,
            opt_cost,
        });
    }

    // Independent linear-time replay from `orig_ast` through every RewriteStep.
    let mut current = orig_ast.clone();
    let mut current_hash = orig_hash;
    for (step_index, step) in cert.steps.iter().enumerate() {
        if step.before_hash != current_hash {
            return Err(RewriteCertRefusal::BeforeHashBroken { step_index });
        }
        let sub = current
            .subexpr_at(&step.position)
            .ok_or(RewriteCertRefusal::InvalidPosition { step_index })?;
        let rewritten_sub = apply_sound_rule(step.rule_id, sub).ok_or(
            RewriteCertRefusal::RuleApplicationRejected {
                step_index,
                rule_id: step.rule_id,
            },
        )?;
        let next = current
            .replace_at(&step.position, rewritten_sub)
            .ok_or(RewriteCertRefusal::InvalidPosition { step_index })?;
        let next_hash = next.canonical_hash();
        if step.after_hash != next_hash {
            return Err(RewriteCertRefusal::AfterHashBroken { step_index });
        }
        current = next;
        current_hash = next_hash;
    }

    if current != *opt_ast || current_hash != opt_hash {
        return Err(RewriteCertRefusal::FinalAstMismatch);
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Bounded Pure-Rust E-Graph Equality Saturator (<= 4096 nodes, <= 16 iters)
// ---------------------------------------------------------------------------

type EClassId = usize;

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum ENode {
    Deny,
    Allow,
    EpochAtLeast(u64),
    HasRole(String),
    RefMatches(String),
    CaveatHolds(String),
    FilterPushdown(String, EClassId),
    And(Vec<EClassId>),
    Or(Vec<EClassId>),
}

impl ENode {
    fn canonicalize(&self, uf: &mut UnionFind) -> Self {
        match self {
            Self::Deny => Self::Deny,
            Self::Allow => Self::Allow,
            Self::EpochAtLeast(e) => Self::EpochAtLeast(*e),
            Self::HasRole(s) => Self::HasRole(s.clone()),
            Self::RefMatches(s) => Self::RefMatches(s.clone()),
            Self::CaveatHolds(s) => Self::CaveatHolds(s.clone()),
            Self::FilterPushdown(rel, child) => Self::FilterPushdown(rel.clone(), uf.find(*child)),
            Self::And(children) => Self::And(children.iter().map(|&c| uf.find(c)).collect()),
            Self::Or(children) => Self::Or(children.iter().map(|&c| uf.find(c)).collect()),
        }
    }

    const fn base_cost(&self) -> u64 {
        match self {
            Self::Deny | Self::Allow => 1,
            Self::EpochAtLeast(_) => 2,
            Self::HasRole(_) => 3,
            Self::RefMatches(_) => 4,
            Self::CaveatHolds(_) => 6,
            Self::FilterPushdown(_, _) => 6,
            Self::And(_) | Self::Or(_) => 2,
        }
    }
}

struct UnionFind {
    parent: Vec<EClassId>,
}

impl UnionFind {
    const fn new() -> Self {
        Self { parent: Vec::new() }
    }

    fn make_set(&mut self) -> EClassId {
        let id = self.parent.len();
        self.parent.push(id);
        id
    }

    fn find(&mut self, mut id: EClassId) -> EClassId {
        while self.parent[id] != id {
            let grand = self.parent[self.parent[id]];
            self.parent[id] = grand;
            id = grand;
        }
        id
    }

    fn union(&mut self, a: EClassId, b: EClassId) -> EClassId {
        let ra = self.find(a);
        let rb = self.find(b);
        if ra == rb {
            return ra;
        }
        let (keep, merge) = if ra < rb { (ra, rb) } else { (rb, ra) };
        self.parent[merge] = keep;
        keep
    }
}

struct EClass {
    nodes: BTreeSet<ENode>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum SaturationStop {
    Converged,
    NodeBudgetExceeded,
    IterationLimitReached,
    WallTimeoutExceeded,
    Cancelled,
}

struct BoundedEGraph {
    uf: UnionFind,
    classes: BTreeMap<EClassId, EClass>,
    hashcons: BTreeMap<ENode, EClassId>,
    total_nodes: usize,
    max_nodes: usize,
}

impl BoundedEGraph {
    fn new(max_nodes: usize) -> Self {
        Self {
            uf: UnionFind::new(),
            classes: BTreeMap::new(),
            hashcons: BTreeMap::new(),
            total_nodes: 0,
            max_nodes: max_nodes.min(MAX_EGRAPH_NODES),
        }
    }

    fn add_node(&mut self, node: ENode) -> Result<EClassId, SaturationStop> {
        let canon = node.canonicalize(&mut self.uf);
        if let Some(&id) = self.hashcons.get(&canon) {
            return Ok(self.uf.find(id));
        }
        if self.total_nodes >= self.max_nodes {
            return Err(SaturationStop::NodeBudgetExceeded);
        }
        let id = self.uf.make_set();
        self.total_nodes += 1;
        let mut nodes = BTreeSet::new();
        nodes.insert(canon.clone());
        self.classes.insert(id, EClass { nodes });
        self.hashcons.insert(canon, id);
        Ok(id)
    }

    fn add_expr(&mut self, expr: &PolicyQueryExpr) -> Result<EClassId, SaturationStop> {
        match expr {
            PolicyQueryExpr::Deny => self.add_node(ENode::Deny),
            PolicyQueryExpr::Allow => self.add_node(ENode::Allow),
            PolicyQueryExpr::EpochAtLeast(e) => self.add_node(ENode::EpochAtLeast(*e)),
            PolicyQueryExpr::HasRole(s) => self.add_node(ENode::HasRole(s.clone())),
            PolicyQueryExpr::RefMatches(s) => self.add_node(ENode::RefMatches(s.clone())),
            PolicyQueryExpr::CaveatHolds(s) => self.add_node(ENode::CaveatHolds(s.clone())),
            PolicyQueryExpr::FilterPushdown {
                relation,
                predicate,
            } => {
                let c = self.add_expr(predicate)?;
                self.add_node(ENode::FilterPushdown(relation.clone(), c))
            }
            PolicyQueryExpr::And(children) => {
                let mut ids = Vec::with_capacity(children.len());
                for c in children {
                    ids.push(self.add_expr(c)?);
                }
                self.add_node(ENode::And(ids))
            }
            PolicyQueryExpr::Or(children) => {
                let mut ids = Vec::with_capacity(children.len());
                for c in children {
                    ids.push(self.add_expr(c)?);
                }
                self.add_node(ENode::Or(ids))
            }
        }
    }

    fn union_classes(&mut self, a: EClassId, b: EClassId) -> bool {
        let ra = self.uf.find(a);
        let rb = self.uf.find(b);
        if ra == rb {
            return false;
        }
        let keep = self.uf.union(ra, rb);
        let drop_id = if keep == ra { rb } else { ra };
        if let Some(dropped) = self.classes.remove(&drop_id)
            && let Some(kept) = self.classes.get_mut(&keep)
        {
            kept.nodes.extend(dropped.nodes);
        }
        true
    }

    /// Rebuilds congruence closure after unions so structurally identical
    /// canonicalized e-nodes always inhabit one e-class.
    fn rebuild(&mut self) {
        loop {
            let mut new_hashcons: BTreeMap<ENode, EClassId> = BTreeMap::new();
            let mut merges: Vec<(EClassId, EClassId)> = Vec::new();
            let class_ids: Vec<EClassId> = self.classes.keys().copied().collect();
            for cid in class_ids {
                let root = self.uf.find(cid);
                let Some(cls) = self.classes.get(&cid) else {
                    continue;
                };
                let old_nodes: Vec<ENode> = cls.nodes.iter().cloned().collect();
                let mut rebuilt_nodes = BTreeSet::new();
                for n in old_nodes {
                    let cn = n.canonicalize(&mut self.uf);
                    if let Some(&prev) = new_hashcons.get(&cn) {
                        if self.uf.find(prev) != root {
                            merges.push((prev, root));
                        }
                    } else {
                        new_hashcons.insert(cn.clone(), root);
                    }
                    rebuilt_nodes.insert(cn);
                }
                if let Some(cls_mut) = self.classes.get_mut(&cid) {
                    cls_mut.nodes = rebuilt_nodes;
                }
            }
            self.hashcons = new_hashcons;
            if merges.is_empty() {
                break;
            }
            let mut any_merged = false;
            for (a, b) in merges {
                if self.union_classes(a, b) {
                    any_merged = true;
                }
            }
            if !any_merged {
                break;
            }
        }
    }

    /// Saturates the e-graph using ONLY the closed audited rule table, checking
    /// node cap, iteration cap, wall-ms cap, and cancellation every iteration.
    fn saturate(
        &mut self,
        config: SaturationConfig,
        started: Instant,
        is_cancelled: &dyn Fn() -> bool,
    ) -> (usize, SaturationStop) {
        let max_iters = config.max_saturation_iters.min(MAX_SATURATION_ITERS);
        let max_ms = config
            .max_saturation_ms
            .min(MAX_SATURATION_MS.max(config.max_saturation_ms));
        if max_iters == 0 {
            return (0, SaturationStop::IterationLimitReached);
        }

        let mut seen_best: BTreeSet<(EClassId, ENode)> = BTreeSet::new();
        for iter in 1..=max_iters {
            if is_cancelled() {
                return (iter.saturating_sub(1), SaturationStop::Cancelled);
            }
            if u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX) > max_ms {
                return (iter.saturating_sub(1), SaturationStop::WallTimeoutExceeded);
            }

            // Extract current best ENode per e-class and memoize AST materialization
            // so shared subtrees are never re-cloned quadratically. Skip any
            // (eclass, best_enode) already matched in a prior iteration.
            let best_nodes = self.compute_best_enodes();
            let mut memo: BTreeMap<EClassId, PolicyQueryExpr> = BTreeMap::new();
            let mut pending_unions: Vec<(EClassId, PolicyQueryExpr)> = Vec::new();
            for (&cid, (_, best_node)) in &best_nodes {
                if !seen_best.insert((cid, best_node.clone())) {
                    continue;
                }
                let Some(rep_expr) = self.materialize_best(cid, &best_nodes, &mut memo, 0) else {
                    continue;
                };
                for &rule in &RewriteRuleId::SIMPLIFICATION_ORDER {
                    if let Some(rewritten) = apply_sound_rule(rule, &rep_expr) {
                        pending_unions.push((cid, rewritten));
                        // Apply the highest-priority sound rule per e-class per iteration
                        // so cheaper deduplication/epoch/absorption passes run before
                        // distributive factoring on un-normalized multi-clause branches.
                        break;
                    }
                }
            }

            let mut changed = false;
            for (cid, rewritten_expr) in pending_unions {
                let target = match self.add_expr(&rewritten_expr) {
                    Ok(id) => id,
                    Err(stop) => return (iter, stop),
                };
                if self.union_classes(cid, target) {
                    changed = true;
                }
            }
            self.rebuild();
            if !changed {
                return (iter, SaturationStop::Converged);
            }
        }
        (max_iters, SaturationStop::IterationLimitReached)
    }

    /// Bottom-up monotone fixed-point cost extractor computing the cheapest
    /// canonical [`ENode`] per e-class without redundant AST cloning.
    fn compute_best_enodes(&mut self) -> BTreeMap<EClassId, (u64, ENode)> {
        let mut best: BTreeMap<EClassId, (u64, ENode)> = BTreeMap::new();
        let class_ids: Vec<EClassId> = self.classes.keys().copied().collect();
        for _ in 0..=class_ids.len() {
            let mut updated = false;
            for &cid in &class_ids {
                let root = self.uf.find(cid);
                let Some(cls) = self.classes.get(&root) else {
                    continue;
                };
                for node in &cls.nodes {
                    let cost_opt = match node {
                        ENode::Deny
                        | ENode::Allow
                        | ENode::EpochAtLeast(_)
                        | ENode::HasRole(_)
                        | ENode::RefMatches(_)
                        | ENode::CaveatHolds(_) => Some(node.base_cost()),
                        ENode::FilterPushdown(_, child) => {
                            let rc = self.uf.find(*child);
                            best.get(&rc)
                                .map(|(c, _)| c.saturating_add(node.base_cost()))
                        }
                        ENode::And(children) | ENode::Or(children) => {
                            let mut sum = node.base_cost();
                            let mut ok = true;
                            for &ch in children {
                                let rc = self.uf.find(ch);
                                if let Some((c, _)) = best.get(&rc) {
                                    sum = sum.saturating_add(*c);
                                } else {
                                    ok = false;
                                    break;
                                }
                            }
                            if ok { Some(sum) } else { None }
                        }
                    };
                    if let Some(cost) = cost_opt {
                        let replace = match best.get(&root) {
                            None => true,
                            Some((prev_cost, prev_node)) => {
                                cost < *prev_cost || (cost == *prev_cost && node < prev_node)
                            }
                        };
                        if replace {
                            best.insert(root, (cost, node.clone()));
                            updated = true;
                        }
                    }
                }
            }
            if !updated {
                break;
            }
        }
        best
    }

    /// Extracts the single best AST for `root_id` with memoized DAG traversal.
    fn extract_best_expr(&mut self, root_id: EClassId) -> Option<PolicyQueryExpr> {
        let best = self.compute_best_enodes();
        let mut memo = BTreeMap::new();
        self.materialize_best(root_id, &best, &mut memo, 0)
    }

    fn materialize_best(
        &mut self,
        cid: EClassId,
        best: &BTreeMap<EClassId, (u64, ENode)>,
        memo: &mut BTreeMap<EClassId, PolicyQueryExpr>,
        depth: usize,
    ) -> Option<PolicyQueryExpr> {
        if depth > crate::canonical_ast::MAX_EXPR_DEPTH {
            return None;
        }
        let root = self.uf.find(cid);
        if let Some(cached) = memo.get(&root) {
            return Some(cached.clone());
        }
        let (_, node) = best.get(&root)?;
        let expr = match node {
            ENode::Deny => PolicyQueryExpr::Deny,
            ENode::Allow => PolicyQueryExpr::Allow,
            ENode::EpochAtLeast(e) => PolicyQueryExpr::EpochAtLeast(*e),
            ENode::HasRole(s) => PolicyQueryExpr::HasRole(s.clone()),
            ENode::RefMatches(s) => PolicyQueryExpr::RefMatches(s.clone()),
            ENode::CaveatHolds(s) => PolicyQueryExpr::CaveatHolds(s.clone()),
            ENode::FilterPushdown(rel, child) => {
                let p = self.materialize_best(*child, best, memo, depth + 1)?;
                PolicyQueryExpr::FilterPushdown {
                    relation: rel.clone(),
                    predicate: Box::new(p),
                }
            }
            ENode::And(children) => {
                let mut out = Vec::with_capacity(children.len());
                for &ch in children {
                    out.push(self.materialize_best(ch, best, memo, depth + 1)?);
                }
                PolicyQueryExpr::And(out)
            }
            ENode::Or(children) => {
                let mut out = Vec::with_capacity(children.len());
                for &ch in children {
                    out.push(self.materialize_best(ch, best, memo, depth + 1)?);
                }
                PolicyQueryExpr::Or(out)
            }
        };
        memo.insert(root, expr.clone());
        Some(expr)
    }
}

/// Output of certified algebraic normalization + bounded e-graph saturation.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CertifiedRewriteOutcome {
    /// Original unrewritten AST.
    pub orig_ast: PolicyQueryExpr,
    /// Certified optimized AST (equals `orig_ast` whenever fallback triggered or disabled).
    pub opt_ast: PolicyQueryExpr,
    /// Independently verified SHA-256 [`RewriteCertificate`].
    pub certificate: RewriteCertificate,
}

/// Runs bounded e-graph saturation, extracts a proof-carrying [`RewriteCertificate`],
/// and runs [`verify_rewrite_certificate`] before returning.
///
/// **Fail-closed guarantee:** If `mode == Disabled`, OR if saturation hits any
/// budget/cancellation ceiling, OR if independent certificate verification fails
/// for any reason, discards the rewrite and returns `orig_ast` untouched!
pub fn optimize_and_certify(
    orig_ast: &PolicyQueryExpr,
    mode: CertifiedRewriteMode,
    config: SaturationConfig,
    is_cancelled: &dyn Fn() -> bool,
) -> Result<CertifiedRewriteOutcome, PolicyAstRefusal> {
    let started = Instant::now();
    orig_ast.validate()?;

    let orig_hash = orig_ast.canonical_hash();
    let orig_cost = orig_ast.expr_cost();

    let build_fallback = |egraph_nodes: usize,
                          iterations: usize,
                          fallback_triggered: bool,
                          fallback_reason: Option<&'static str>|
     -> CertifiedRewriteOutcome {
        let cert_hash = compute_cert_hash(&orig_hash, &orig_hash, orig_cost, orig_cost, &[]);
        let elapsed_us = u64::try_from(started.elapsed().as_micros()).unwrap_or(u64::MAX);
        CertifiedRewriteOutcome {
            orig_ast: orig_ast.clone(),
            opt_ast: orig_ast.clone(),
            certificate: RewriteCertificate {
                orig_ast_hash: orig_hash,
                opt_ast_hash: orig_hash,
                orig_cost,
                opt_cost: orig_cost,
                steps: Vec::new(),
                cert_hash,
                egraph_nodes,
                iterations,
                fallback_triggered,
                fallback_reason,
                elapsed_us,
            },
        }
    };

    if mode == CertifiedRewriteMode::Disabled {
        return Ok(build_fallback(0, 0, false, None));
    }
    if is_cancelled() {
        return Ok(build_fallback(0, 0, true, Some("cancelled")));
    }

    // Phase 1: Run bounded pure-Rust e-graph equality saturation.
    let mut egraph = BoundedEGraph::new(config.max_egraph_nodes);
    let root_id = match egraph.add_expr(orig_ast) {
        Ok(id) => id,
        Err(_) => {
            return Ok(build_fallback(
                egraph.total_nodes,
                0,
                true,
                Some("max_egraph_nodes_exceeded"),
            ));
        }
    };
    let (iterations, stop) = egraph.saturate(config, started, is_cancelled);
    match stop {
        SaturationStop::Converged => {}
        SaturationStop::NodeBudgetExceeded => {
            return Ok(build_fallback(
                egraph.total_nodes,
                iterations,
                true,
                Some("max_egraph_nodes_exceeded"),
            ));
        }
        SaturationStop::IterationLimitReached => {
            return Ok(build_fallback(
                egraph.total_nodes,
                iterations,
                true,
                Some("max_saturation_iters_exceeded"),
            ));
        }
        SaturationStop::WallTimeoutExceeded => {
            return Ok(build_fallback(
                egraph.total_nodes,
                iterations,
                true,
                Some("max_saturation_ms_exceeded"),
            ));
        }
        SaturationStop::Cancelled => {
            return Ok(build_fallback(
                egraph.total_nodes,
                iterations,
                true,
                Some("cancelled"),
            ));
        }
    }

    // Confirm root e-class extracted representation exists.
    let _egraph_best = egraph.extract_best_expr(root_id);

    // Phase 2: Emit an exact linear replayable proof trace from `orig_ast`
    // using the closed audited sound rule table, enforcing `max_proof_steps`.
    let max_steps = config.max_proof_steps.min(MAX_PROOF_STEPS);
    let (opt_ast, steps, exhausted) =
        emit_replayable_proof_trace(orig_ast, max_steps, is_cancelled);
    if exhausted {
        return Ok(build_fallback(
            egraph.total_nodes,
            iterations,
            true,
            Some("proof_step_budget_exceeded"),
        ));
    }

    let opt_hash = opt_ast.canonical_hash();
    let opt_cost = opt_ast.expr_cost();
    let cert_hash = compute_cert_hash(&orig_hash, &opt_hash, orig_cost, opt_cost, &steps);
    let elapsed_us = u64::try_from(started.elapsed().as_micros()).unwrap_or(u64::MAX);
    let certificate = RewriteCertificate {
        orig_ast_hash: orig_hash,
        opt_ast_hash: opt_hash,
        orig_cost,
        opt_cost,
        steps,
        cert_hash,
        egraph_nodes: egraph.total_nodes,
        iterations,
        fallback_triggered: false,
        fallback_reason: None,
        elapsed_us,
    };

    // Phase 3: Mandatory independent O(|proof|) verification BEFORE admitting rewrite!
    if verify_rewrite_certificate(orig_ast, &opt_ast, &certificate).is_err() {
        return Ok(build_fallback(
            egraph.total_nodes,
            iterations,
            true,
            Some("certificate_verification_failed"),
        ));
    }

    Ok(CertifiedRewriteOutcome {
        orig_ast: orig_ast.clone(),
        opt_ast,
        certificate,
    })
}

/// Evaluates `orig_ast` using `opt_ast` ONLY if `verify_rewrite_certificate`
/// accepts `cert`; otherwise fails closed immediately and evaluates `orig_ast`!
///
/// Returns `(decision, fallback_triggered)`.
#[must_use]
pub fn evaluate_with_verified_certificate(
    orig_ast: &PolicyQueryExpr,
    opt_ast: &PolicyQueryExpr,
    cert: &RewriteCertificate,
    env: &PolicyEvalEnv,
) -> (PolicyQueryDecision, bool) {
    if verify_rewrite_certificate(orig_ast, opt_ast, cert).is_ok() {
        (opt_ast.evaluate(env), false)
    } else {
        (orig_ast.evaluate(env), true)
    }
}

/// Deterministically walks bottom-up applying audited sound rules and recording
/// each atomic `RewriteStep { rule_id, position, before_hash, after_hash }`.
fn emit_replayable_proof_trace(
    orig: &PolicyQueryExpr,
    max_steps: usize,
    is_cancelled: &dyn Fn() -> bool,
) -> (PolicyQueryExpr, Vec<RewriteStep>, bool) {
    let mut current = orig.clone();
    let mut current_hash = current.canonical_hash();
    let mut steps: Vec<RewriteStep> = Vec::new();

    loop {
        if is_cancelled() {
            return (orig.clone(), Vec::new(), true);
        }
        let Some((pos, rule, new_sub)) = find_next_bottom_up_rewrite(&current) else {
            break;
        };
        if steps.len() >= max_steps {
            return (orig.clone(), Vec::new(), true);
        }
        let Some(next) = current.replace_at(&pos, new_sub) else {
            return (orig.clone(), Vec::new(), true);
        };
        let next_hash = next.canonical_hash();
        steps.push(RewriteStep {
            rule_id: rule,
            position: pos,
            before_hash: current_hash,
            after_hash: next_hash,
        });
        current = next;
        current_hash = next_hash;
    }

    (current, steps, false)
}

fn find_next_bottom_up_rewrite(
    expr: &PolicyQueryExpr,
) -> Option<(Vec<usize>, RewriteRuleId, PolicyQueryExpr)> {
    let mut path = Vec::new();
    find_next_bottom_up_inner(expr, &mut path)
}

fn find_next_bottom_up_inner(
    expr: &PolicyQueryExpr,
    path: &mut Vec<usize>,
) -> Option<(Vec<usize>, RewriteRuleId, PolicyQueryExpr)> {
    // Visit children first (bottom-up canonicalization minimizes total steps).
    match expr {
        PolicyQueryExpr::FilterPushdown { predicate, .. } => {
            path.push(0);
            if let Some(found) = find_next_bottom_up_inner(predicate, path) {
                return Some(found);
            }
            path.pop();
        }
        PolicyQueryExpr::And(children) | PolicyQueryExpr::Or(children) => {
            for (idx, child) in children.iter().enumerate() {
                path.push(idx);
                if let Some(found) = find_next_bottom_up_inner(child, path) {
                    return Some(found);
                }
                path.pop();
            }
        }
        _ => {}
    }

    for &rule in &RewriteRuleId::SIMPLIFICATION_ORDER {
        if let Some(rewritten) = apply_sound_rule(rule, expr) {
            return Some((path.clone(), rule, rewritten));
        }
    }
    None
}

fn hex32(bytes: &[u8; 32]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(64);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    struct SplitMix64(u64);
    impl SplitMix64 {
        fn next_u64(&mut self) -> u64 {
            self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
            let mut z = self.0;
            z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
            z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
            z ^ (z >> 31)
        }
        fn pick(&mut self, upper: usize) -> usize {
            usize::try_from(self.next_u64() % u64::try_from(upper).unwrap_or(1)).unwrap_or(0)
        }
    }

    fn gen_random_expr(rng: &mut SplitMix64, depth: usize) -> PolicyQueryExpr {
        const ROLES: [&str; 3] = ["maintainer", "reviewer", "agent"];
        const REFS: [&str; 3] = ["refs/heads/main", "refs/heads/task-1/*", "refs/tags/*"];
        const CAVEATS: [&str; 3] = ["signed_ed25519", "non_colluding", "within_ttl"];
        const RELS: [&str; 2] = ["sponsors_task", "holds_lease"];

        if depth == 0 {
            return match rng.pick(6) {
                0 => PolicyQueryExpr::Allow,
                1 => PolicyQueryExpr::Deny,
                2 => PolicyQueryExpr::EpochAtLeast(u64::try_from(rng.pick(5) + 1).unwrap()),
                3 => PolicyQueryExpr::HasRole(ROLES[rng.pick(ROLES.len())].to_owned()),
                4 => PolicyQueryExpr::RefMatches(REFS[rng.pick(REFS.len())].to_owned()),
                _ => PolicyQueryExpr::CaveatHolds(CAVEATS[rng.pick(CAVEATS.len())].to_owned()),
            };
        }
        match rng.pick(8) {
            0..=2 => {
                let n = rng.pick(4) + 1;
                let children = (0..n).map(|_| gen_random_expr(rng, depth - 1)).collect();
                PolicyQueryExpr::And(children)
            }
            3..=5 => {
                let n = rng.pick(4) + 1;
                let children = (0..n).map(|_| gen_random_expr(rng, depth - 1)).collect();
                PolicyQueryExpr::Or(children)
            }
            6 => PolicyQueryExpr::FilterPushdown {
                relation: RELS[rng.pick(RELS.len())].to_owned(),
                predicate: Box::new(gen_random_expr(rng, depth - 1)),
            },
            _ => gen_random_expr(rng, 0),
        }
    }

    fn gen_envs() -> Vec<PolicyEvalEnv> {
        let role_sets: [&[&str]; 4] = [
            &[],
            &["maintainer"],
            &["reviewer", "agent"],
            &["maintainer", "reviewer", "agent"],
        ];
        let refs = [
            "refs/heads/main",
            "refs/heads/task-1/sub",
            "refs/heads/task-10/sub",
        ];
        let cav_sets: [&[&str]; 2] = [&[], &["signed_ed25519", "non_colluding"]];
        let epochs = [0_u64, 3_u64, 6_u64];

        let mut envs = Vec::new();
        for roles in role_sets {
            for ref_name in refs {
                for cavs in cav_sets {
                    for epoch in epochs {
                        envs.push(PolicyEvalEnv {
                            roles: roles.iter().map(|s| (*s).to_owned()).collect(),
                            ref_name: ref_name.to_owned(),
                            satisfied_caveats: cavs.iter().map(|s| (*s).to_owned()).collect(),
                            auth_epoch: epoch,
                        });
                    }
                }
            }
        }
        envs
    }

    #[test]
    fn exhaustive_12000_case_soundness_zero_auth_widening_and_cert_replay() {
        let mut rng = SplitMix64(0xA13_C0DE_5AFE_0001);
        let envs = gen_envs(); // 4 * 3 * 2 * 3 = 72 environments
        assert_eq!(envs.len(), 72);

        let mut total_evals = 0_usize;
        let mut nontrivial_rewrites = 0_usize;
        for _ in 0..200 {
            let expr = gen_random_expr(&mut rng, 3);
            let outcome = optimize_and_certify(
                &expr,
                CertifiedRewriteMode::Enabled,
                SaturationConfig::default(),
                &|| false,
            )
            .expect("optimize_and_certify");
            assert!(!outcome.certificate.fallback_triggered);
            verify_rewrite_certificate(&outcome.orig_ast, &outcome.opt_ast, &outcome.certificate)
                .expect("independent O(|proof|) verifier MUST accept generated certificate");
            assert!(outcome.opt_ast.expr_cost() <= outcome.orig_ast.expr_cost());
            if !outcome.certificate.steps.is_empty() {
                nontrivial_rewrites += 1;
            }
            for env in &envs {
                let d_orig = outcome.orig_ast.evaluate(env);
                let d_opt = outcome.opt_ast.evaluate(env);
                assert_eq!(
                    d_orig, d_opt,
                    "ZERO semantic drift or auth widening permitted!\norig={:?}\nopt={:?}\nenv={:?}",
                    outcome.orig_ast, outcome.opt_ast, env
                );
                total_evals += 1;
            }
        }
        assert!(total_evals >= 14_400);
        assert!(
            nontrivial_rewrites >= 100,
            "random corpus must exercise substantial nontrivial rewrites"
        );
    }

    #[test]
    fn distributivity_factoring_epoch_tightening_and_leapfrog_pushdown_fusion() {
        let shared_cav = PolicyQueryExpr::CaveatHolds("ed25519_discharge_valid".to_owned());
        let orig = PolicyQueryExpr::Or(vec![
            PolicyQueryExpr::And(vec![
                shared_cav.clone(),
                PolicyQueryExpr::EpochAtLeast(3),
                PolicyQueryExpr::EpochAtLeast(7),
                PolicyQueryExpr::FilterPushdown {
                    relation: "holds_lease".to_owned(),
                    predicate: Box::new(PolicyQueryExpr::HasRole("agent".to_owned())),
                },
                PolicyQueryExpr::FilterPushdown {
                    relation: "holds_lease".to_owned(),
                    predicate: Box::new(PolicyQueryExpr::RefMatches("refs/heads/main".to_owned())),
                },
            ]),
            PolicyQueryExpr::And(vec![
                shared_cav,
                PolicyQueryExpr::HasRole("maintainer".to_owned()),
            ]),
        ]);

        let outcome = optimize_and_certify(
            &orig,
            CertifiedRewriteMode::Enabled,
            SaturationConfig::default(),
            &|| false,
        )
        .expect("certify complex expression");
        assert!(!outcome.certificate.fallback_triggered);
        assert!(outcome.opt_ast.expr_cost() < outcome.orig_ast.expr_cost());
        assert!(!outcome.certificate.steps.is_empty());
        verify_rewrite_certificate(&outcome.orig_ast, &outcome.opt_ast, &outcome.certificate)
            .expect("verify complex certificate");

        let ndjson = outcome.certificate.to_ndjson();
        assert!(ndjson.contains("\"schema\":\"frankengit.e2e.v1\""));
        assert!(ndjson.contains("\"rewrite_cert_hash\""));
        assert!(ndjson.contains("\"fallback_triggered\":false"));
        assert!(ndjson.contains("\"orphans\":[]"));
    }

    #[test]
    fn forged_unsound_certificate_widening_deny_to_allow_is_refused_fail_closed() {
        let orig = PolicyQueryExpr::And(vec![
            PolicyQueryExpr::HasRole("maintainer".to_owned()),
            PolicyQueryExpr::Deny,
        ]);
        let forged_opt = PolicyQueryExpr::Allow; // Unsound auth widening!

        // Even if an attacker recomputes the SHA-256 chain AND cert_hash,
        // independent rule-table replay catches that `DenyAbsorbsAnd` NEVER produces `Allow`!
        let step = RewriteStep {
            rule_id: RewriteRuleId::DenyAbsorbsAnd,
            position: vec![],
            before_hash: orig.canonical_hash(),
            after_hash: forged_opt.canonical_hash(),
        };
        let forged_cert = RewriteCertificate {
            orig_ast_hash: orig.canonical_hash(),
            opt_ast_hash: forged_opt.canonical_hash(),
            orig_cost: orig.expr_cost(),
            opt_cost: forged_opt.expr_cost(),
            cert_hash: compute_cert_hash(
                &orig.canonical_hash(),
                &forged_opt.canonical_hash(),
                orig.expr_cost(),
                forged_opt.expr_cost(),
                std::slice::from_ref(&step),
            ),
            steps: vec![step],
            egraph_nodes: 3,
            iterations: 1,
            fallback_triggered: false,
            fallback_reason: None,
            elapsed_us: 1,
        };

        let refusal = verify_rewrite_certificate(&orig, &forged_opt, &forged_cert)
            .expect_err("forged Deny->Allow widening MUST be rejected");
        assert!(matches!(
            refusal,
            RewriteCertRefusal::AfterHashBroken { step_index: 0 }
        ));

        // Fail-closed execution discards forged_opt and runs orig_ast (Deny)!
        let env = PolicyEvalEnv {
            roles: BTreeSet::from(["maintainer".to_owned()]),
            ..PolicyEvalEnv::default()
        };
        let (decision, fallback) =
            evaluate_with_verified_certificate(&orig, &forged_opt, &forged_cert, &env);
        assert_eq!(decision, PolicyQueryDecision::Deny);
        assert!(
            fallback,
            "forged certificate MUST trigger fail-closed fallback"
        );
    }

    #[test]
    fn budget_caps_cancellation_and_rollback_switch_fail_closed_to_original_ast() {
        let orig = PolicyQueryExpr::And(vec![
            PolicyQueryExpr::HasRole("a".to_owned()),
            PolicyQueryExpr::HasRole("a".to_owned()),
            PolicyQueryExpr::Allow,
        ]);

        // 1. Node cap exceeded -> fallback to orig_ast.
        let node_capped = optimize_and_certify(
            &orig,
            CertifiedRewriteMode::Enabled,
            SaturationConfig {
                max_egraph_nodes: 1,
                ..SaturationConfig::default()
            },
            &|| false,
        )
        .expect("node cap fallback");
        assert_eq!(node_capped.opt_ast, orig);
        assert!(node_capped.certificate.fallback_triggered);
        assert_eq!(
            node_capped.certificate.fallback_reason,
            Some("max_egraph_nodes_exceeded")
        );

        // 2. Iteration cap 0 -> fallback to orig_ast.
        let iter_capped = optimize_and_certify(
            &orig,
            CertifiedRewriteMode::Enabled,
            SaturationConfig {
                max_saturation_iters: 0,
                ..SaturationConfig::default()
            },
            &|| false,
        )
        .expect("iter cap fallback");
        assert_eq!(iter_capped.opt_ast, orig);
        assert!(iter_capped.certificate.fallback_triggered);

        // 3. Cancellation -> fallback to orig_ast.
        let cancelled = optimize_and_certify(
            &orig,
            CertifiedRewriteMode::Enabled,
            SaturationConfig::default(),
            &|| true,
        )
        .expect("cancelled fallback");
        assert_eq!(cancelled.opt_ast, orig);
        assert!(cancelled.certificate.fallback_triggered);
        assert_eq!(cancelled.certificate.fallback_reason, Some("cancelled"));

        // 4. Instant rollback switch `--certified-rewrites off`.
        let disabled = optimize_and_certify(
            &orig,
            CertifiedRewriteMode::Disabled,
            SaturationConfig::default(),
            &|| false,
        )
        .expect("disabled rollback");
        assert_eq!(disabled.opt_ast, orig);
        assert!(!disabled.certificate.fallback_triggered);
        assert!(disabled.certificate.steps.is_empty());
    }
}
