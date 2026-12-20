#![forbid(unsafe_code)]

//! Canonical algebraic IR for policy and query authorization predicates
//! (`frankengit-po3tr`, `A13`, `07-ALGEBRAIC-NORMALIZATION`).
//!
//! Defines a closed, finite-depth, side-effect-free expression language
//! [`PolicyQueryExpr`] covering Boolean/lattice authorization predicates,
//! ephemeral Ed25519 capability caveats (`A5`), monotone revocation/policy
//! epoch floors, and pre-traversal Leapfrog auth-filter pushdowns (`A10`).
//!
//! # Constitutional Guarantees
//! - `#![forbid(unsafe_code)]`, zero floating-point arithmetic, zero ambient I/O.
//! - Deterministic domain-separated SHA-256 hashing (`canonical_hash`).
//! - Strict pre-allocation depth/node/operand limits checked before rewrite work.
//! - `Deny` is the absorbing bottom element (`⊥`) of conjunction (`And`).

use core::fmt;
use std::collections::BTreeSet;

use fgit_crypto::{DigestHasher, Sha256Hasher};

use crate::program::{Predicate, Selector};

/// Maximum nesting depth permitted in a [`PolicyQueryExpr`].
pub const MAX_EXPR_DEPTH: usize = 32;
/// Maximum total AST nodes permitted in a [`PolicyQueryExpr`].
pub const MAX_EXPR_NODES: usize = 1_024;
/// Maximum direct operands in a single `And` / `Or` node.
pub const MAX_EXPR_OPERANDS: usize = 64;
/// Maximum byte length of a role, ref pattern, caveat, or relation identifier.
pub const MAX_EXPR_TOKEN_BYTES: usize = 256;

/// Evaluation verdict for a [`PolicyQueryExpr`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum PolicyQueryDecision {
    /// Bottom element (`⊥`): request or tuple is denied.
    Deny,
    /// Top element (`⊤`): predicate holds.
    Allow,
}

impl PolicyQueryDecision {
    /// Returns `true` iff this decision is [`Self::Allow`].
    #[must_use]
    pub const fn is_allow(self) -> bool {
        matches!(self, Self::Allow)
    }

    /// Lattice meet (`∧`): `Deny` absorbs `Allow`.
    #[must_use]
    pub const fn and(self, other: Self) -> Self {
        match (self, other) {
            (Self::Allow, Self::Allow) => Self::Allow,
            _ => Self::Deny,
        }
    }

    /// Lattice join (`∨`): `Allow` absorbs `Deny`.
    #[must_use]
    pub const fn or(self, other: Self) -> Self {
        match (self, other) {
            (Self::Deny, Self::Deny) => Self::Deny,
            _ => Self::Allow,
        }
    }
}

/// Pure, caller-supplied fact environment for evaluating a [`PolicyQueryExpr`].
///
/// Zero ambient clock or I/O: every fact is passed explicitly so evaluation is
/// 100% deterministic across SHA-1 and SHA-256 repositories.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PolicyEvalEnv {
    /// Authenticated principal roles / team memberships.
    pub roles: BTreeSet<String>,
    /// Canonical target ref name (e.g. `refs/heads/main`).
    pub ref_name: String,
    /// Ephemeral Ed25519 capability caveats satisfied by the presented chain (`A5`).
    pub satisfied_caveats: BTreeSet<String>,
    /// Monotone authorization/revocation policy epoch observed on the input.
    pub auth_epoch: u64,
}

/// Typed refusal returned when a [`PolicyQueryExpr`] violates structural bounds.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PolicyAstRefusal {
    /// Expression exceeded [`MAX_EXPR_DEPTH`].
    DepthExceeded { observed: usize, limit: usize },
    /// Expression exceeded [`MAX_EXPR_NODES`].
    NodeBudgetExceeded { observed: usize, limit: usize },
    /// `And`/`Or` exceeded [`MAX_EXPR_OPERANDS`].
    OperandBudgetExceeded { observed: usize, limit: usize },
    /// Token identifier (role/ref/caveat/relation) was empty or exceeded [`MAX_EXPR_TOKEN_BYTES`].
    InvalidToken { field: &'static str, len: usize },
}

impl fmt::Display for PolicyAstRefusal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::DepthExceeded { observed, limit } => {
                write!(f, "policy AST depth exceeded: {observed} > {limit}")
            }
            Self::NodeBudgetExceeded { observed, limit } => {
                write!(f, "policy AST node count exceeded: {observed} > {limit}")
            }
            Self::OperandBudgetExceeded { observed, limit } => {
                write!(f, "policy AST operand count exceeded: {observed} > {limit}")
            }
            Self::InvalidToken { field, len } => {
                write!(f, "invalid policy AST token `{field}` (len={len})")
            }
        }
    }
}

impl std::error::Error for PolicyAstRefusal {}

/// Closed, typed, finite-depth algebraic policy & query IR (`frankengit-po3tr`).
///
/// Ordering (`Ord`) is canonical and independent of hash-table iteration so
/// commutative sorting is 100% reproducible.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum PolicyQueryExpr {
    /// Constant bottom (`⊥`): unconditionally deny (absorbing under `And`).
    Deny,
    /// Constant top (`⊤`): unconditionally allow (identity under `And`, absorbing under `Or`).
    Allow,
    /// Monotone authorization / revocation epoch floor (`env.auth_epoch >= min_epoch`).
    EpochAtLeast(u64),
    /// Principal holds named canonical role / membership label.
    HasRole(String),
    /// Target ref matches exact ref name or strict slash-bounded `prefix/*` glob.
    RefMatches(String),
    /// Presented Biscuit-style ephemeral capability chain satisfies caveat predicate (`A5`).
    CaveatHolds(String),
    /// Pre-traversal auth-filter pushdown onto a named Leapfrog relation (`A10`).
    ///
    /// Semantically equivalent to `predicate` (`eval(FilterPushdown(r, p), env) == eval(p, env)`)
    /// while recording the relation binding so `fgit-node` pushes it before trie iteration.
    FilterPushdown {
        relation: String,
        predicate: Box<Self>,
    },
    /// Conjunction (`∧`): holds iff every operand holds; empty conjunction is `Allow`.
    And(Vec<Self>),
    /// Disjunction (`∨`): holds iff any operand holds; empty disjunction is `Deny`.
    Or(Vec<Self>),
}

impl PolicyQueryExpr {
    /// Checks structural depth, node-count, operand-count, and token-length limits
    /// BEFORE any saturation or evaluation work.
    pub fn validate(&self) -> Result<usize, PolicyAstRefusal> {
        let mut total_nodes = 0_usize;
        self.validate_inner(1, &mut total_nodes)?;
        Ok(total_nodes)
    }

    fn validate_inner(
        &self,
        depth: usize,
        total_nodes: &mut usize,
    ) -> Result<(), PolicyAstRefusal> {
        if depth > MAX_EXPR_DEPTH {
            return Err(PolicyAstRefusal::DepthExceeded {
                observed: depth,
                limit: MAX_EXPR_DEPTH,
            });
        }
        *total_nodes = total_nodes.saturating_add(1);
        if *total_nodes > MAX_EXPR_NODES {
            return Err(PolicyAstRefusal::NodeBudgetExceeded {
                observed: *total_nodes,
                limit: MAX_EXPR_NODES,
            });
        }
        match self {
            Self::Deny | Self::Allow | Self::EpochAtLeast(_) => Ok(()),
            Self::HasRole(s) => validate_token("role", s),
            Self::RefMatches(s) => validate_token("ref_pattern", s),
            Self::CaveatHolds(s) => validate_token("caveat", s),
            Self::FilterPushdown {
                relation,
                predicate,
            } => {
                validate_token("relation", relation)?;
                predicate.validate_inner(depth + 1, total_nodes)
            }
            Self::And(children) | Self::Or(children) => {
                if children.len() > MAX_EXPR_OPERANDS {
                    return Err(PolicyAstRefusal::OperandBudgetExceeded {
                        observed: children.len(),
                        limit: MAX_EXPR_OPERANDS,
                    });
                }
                for child in children {
                    child.validate_inner(depth + 1, total_nodes)?;
                }
                Ok(())
            }
        }
    }

    /// Evaluates this expression purely against `env`.
    #[must_use]
    pub fn evaluate(&self, env: &PolicyEvalEnv) -> PolicyQueryDecision {
        match self {
            Self::Deny => PolicyQueryDecision::Deny,
            Self::Allow => PolicyQueryDecision::Allow,
            Self::EpochAtLeast(min_epoch) => {
                if env.auth_epoch >= *min_epoch {
                    PolicyQueryDecision::Allow
                } else {
                    PolicyQueryDecision::Deny
                }
            }
            Self::HasRole(role) => {
                if env.roles.contains(role) {
                    PolicyQueryDecision::Allow
                } else {
                    PolicyQueryDecision::Deny
                }
            }
            Self::RefMatches(pattern) => {
                if ref_pattern_matches(pattern, &env.ref_name) {
                    PolicyQueryDecision::Allow
                } else {
                    PolicyQueryDecision::Deny
                }
            }
            Self::CaveatHolds(caveat) => {
                if env.satisfied_caveats.contains(caveat) {
                    PolicyQueryDecision::Allow
                } else {
                    PolicyQueryDecision::Deny
                }
            }
            Self::FilterPushdown { predicate, .. } => predicate.evaluate(env),
            Self::And(children) => {
                let mut acc = PolicyQueryDecision::Allow;
                for child in children {
                    acc = acc.and(child.evaluate(env));
                    if !acc.is_allow() {
                        return PolicyQueryDecision::Deny;
                    }
                }
                acc
            }
            Self::Or(children) => {
                let mut acc = PolicyQueryDecision::Deny;
                for child in children {
                    acc = acc.or(child.evaluate(env));
                    if acc.is_allow() {
                        return PolicyQueryDecision::Allow;
                    }
                }
                acc
            }
        }
    }

    /// Deterministic integer execution cost model (ZERO floating-point).
    ///
    /// Strictly penalizes unflattened nested connectives, duplicate operands,
    /// redundant constants, and redundant `FilterPushdown` wrappers so every
    /// sound simplifying rewrite reduces (or preserves) cost monotonically.
    #[must_use]
    pub fn expr_cost(&self) -> u64 {
        match self {
            Self::Deny | Self::Allow => 1,
            Self::EpochAtLeast(_) => 2,
            Self::HasRole(_) => 3,
            Self::RefMatches(_) => 4,
            Self::CaveatHolds(_) => 6,
            Self::FilterPushdown { predicate, .. } => {
                // Each separate FilterPushdown represents one relation-scan pass (cost 6);
                // fusing two pushdowns on the same relation into `FilterPushdown(r, And(a, b))`
                // eliminates a full pass and strictly reduces cost (10 < 14).
                let base = predicate.expr_cost();
                if matches!(predicate.as_ref(), Self::Allow | Self::Deny) {
                    base.saturating_add(8)
                } else {
                    base.saturating_add(6)
                }
            }
            Self::And(children) => {
                let mut total = 2_u64;
                for child in children {
                    total = total.saturating_add(child.expr_cost());
                    if matches!(child, Self::And(_)) {
                        total = total.saturating_add(4);
                    }
                }
                total
            }
            Self::Or(children) => {
                let mut total = 2_u64;
                for child in children {
                    total = total.saturating_add(child.expr_cost());
                    if matches!(child, Self::Or(_)) {
                        total = total.saturating_add(4);
                    }
                }
                total
            }
        }
    }

    /// Exact node count of this AST.
    #[must_use]
    pub fn node_count(&self) -> usize {
        match self {
            Self::Deny
            | Self::Allow
            | Self::EpochAtLeast(_)
            | Self::HasRole(_)
            | Self::RefMatches(_)
            | Self::CaveatHolds(_) => 1,
            Self::FilterPushdown { predicate, .. } => {
                1_usize.saturating_add(predicate.node_count())
            }
            Self::And(children) | Self::Or(children) => children
                .iter()
                .fold(1_usize, |acc, c| acc.saturating_add(c.node_count())),
        }
    }

    /// Deterministic domain-separated SHA-256 digest of this exact AST.
    #[must_use]
    pub fn canonical_hash(&self) -> [u8; 32] {
        let mut hasher = Sha256Hasher::new();
        DigestHasher::update(&mut hasher, b"fgit-policy-query-expr-v1\0");
        self.hash_into(&mut hasher);
        hasher.finish()
    }

    fn hash_into(&self, hasher: &mut Sha256Hasher) {
        match self {
            Self::Deny => DigestHasher::update(hasher, &[0x01]),
            Self::Allow => DigestHasher::update(hasher, &[0x02]),
            Self::EpochAtLeast(epoch) => {
                DigestHasher::update(hasher, &[0x03]);
                DigestHasher::update(hasher, &epoch.to_be_bytes());
            }
            Self::HasRole(role) => {
                DigestHasher::update(hasher, &[0x04]);
                hash_len_bytes(hasher, role.as_bytes());
            }
            Self::RefMatches(pat) => {
                DigestHasher::update(hasher, &[0x05]);
                hash_len_bytes(hasher, pat.as_bytes());
            }
            Self::CaveatHolds(cav) => {
                DigestHasher::update(hasher, &[0x06]);
                hash_len_bytes(hasher, cav.as_bytes());
            }
            Self::FilterPushdown {
                relation,
                predicate,
            } => {
                DigestHasher::update(hasher, &[0x07]);
                hash_len_bytes(hasher, relation.as_bytes());
                predicate.hash_into(hasher);
            }
            Self::And(children) => {
                DigestHasher::update(hasher, &[0x08]);
                DigestHasher::update(hasher, &(children.len() as u64).to_be_bytes());
                for c in children {
                    c.hash_into(hasher);
                }
            }
            Self::Or(children) => {
                DigestHasher::update(hasher, &[0x09]);
                DigestHasher::update(hasher, &(children.len() as u64).to_be_bytes());
                for c in children {
                    c.hash_into(hasher);
                }
            }
        }
    }

    /// Returns a reference to the sub-expression at child index path `path`
    /// (`&[]` denotes the root; `[0]` denotes child 0 of `And`/`Or` or the
    /// inner predicate of `FilterPushdown`).
    #[must_use]
    pub fn subexpr_at(&self, path: &[usize]) -> Option<&Self> {
        let Some((&first, rest)) = path.split_first() else {
            return Some(self);
        };
        match self {
            Self::FilterPushdown { predicate, .. } if first == 0 => predicate.subexpr_at(rest),
            Self::And(children) | Self::Or(children) => {
                children.get(first).and_then(|c| c.subexpr_at(rest))
            }
            _ => None,
        }
    }

    /// Returns a new AST with the sub-expression at `path` replaced by `replacement`.
    #[must_use]
    pub fn replace_at(&self, path: &[usize], replacement: Self) -> Option<Self> {
        let Some((&first, rest)) = path.split_first() else {
            return Some(replacement);
        };
        match self {
            Self::FilterPushdown {
                relation,
                predicate,
            } if first == 0 => Some(Self::FilterPushdown {
                relation: relation.clone(),
                predicate: Box::new(predicate.replace_at(rest, replacement)?),
            }),
            Self::And(children) => {
                if first >= children.len() {
                    return None;
                }
                let mut next = children.clone();
                next[first] = next[first].replace_at(rest, replacement)?;
                Some(Self::And(next))
            }
            Self::Or(children) => {
                if first >= children.len() {
                    return None;
                }
                let mut next = children.clone();
                next[first] = next[first].replace_at(rest, replacement)?;
                Some(Self::Or(next))
            }
            _ => None,
        }
    }

    /// Lifts a positive compiled [`Predicate`] from `fgit-policy`'s rule
    /// language into [`PolicyQueryExpr`] when all leaf predicates map without
    /// semantic approximation; returns `None` for non-liftable forms so callers
    /// fall back cleanly to the unrewritten evaluator.
    #[must_use]
    pub fn from_compiled_predicate(pred: &Predicate) -> Option<Self> {
        match pred {
            Predicate::Always => Some(Self::Allow),
            Predicate::Never => Some(Self::Deny),
            Predicate::All(items) => {
                let mut out = Vec::with_capacity(items.len());
                for item in items {
                    out.push(Self::from_compiled_predicate(item)?);
                }
                Some(Self::And(out))
            }
            Predicate::Any(items) => {
                let mut out = Vec::with_capacity(items.len());
                for item in items {
                    out.push(Self::from_compiled_predicate(item)?);
                }
                Some(Self::Or(out))
            }
            Predicate::TextMatches {
                selector: Selector::RefName,
                pattern,
            } => Some(Self::RefMatches(pattern.as_str().to_owned())),
            Predicate::TextEquals {
                selector: Selector::RefName,
                value,
            } => Some(Self::RefMatches(value.as_str().to_owned())),
            Predicate::LabelContains { label, .. } => {
                Some(Self::HasRole(label.as_str().to_owned()))
            }
            _ => None,
        }
    }
}

const fn validate_token(field: &'static str, token: &str) -> Result<(), PolicyAstRefusal> {
    if token.is_empty() || token.len() > MAX_EXPR_TOKEN_BYTES {
        return Err(PolicyAstRefusal::InvalidToken {
            field,
            len: token.len(),
        });
    }
    Ok(())
}

fn hash_len_bytes(hasher: &mut Sha256Hasher, bytes: &[u8]) {
    DigestHasher::update(hasher, &(bytes.len() as u64).to_be_bytes());
    DigestHasher::update(hasher, bytes);
}

/// Strict boundary-safe ref pattern matcher:
/// - exact string equality (`refs/heads/main`), OR
/// - trailing `/*` prefix match respecting `/` boundary so `refs/heads/task-1/*`
///   matches `refs/heads/task-1/a` and NEVER matches `refs/heads/task-10/a`!
#[must_use]
pub fn ref_pattern_matches(pattern: &str, ref_name: &str) -> bool {
    if pattern == "*" {
        return !ref_name.is_empty();
    }
    if let Some(prefix) = pattern.strip_suffix("/*") {
        let Some(rest) = ref_name.strip_prefix(prefix) else {
            return false;
        };
        rest.starts_with('/') && rest.len() > 1
    } else {
        pattern == ref_name
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn deny_dominance_and_ref_prefix_boundary_and_positional_replace() {
        let mut env = PolicyEvalEnv {
            roles: BTreeSet::from(["maintainer".to_owned()]),
            ref_name: "refs/heads/task-10/fix".to_owned(),
            satisfied_caveats: BTreeSet::from(["signed_commit".to_owned()]),
            auth_epoch: 7,
        };

        // Strict `/` boundary: `refs/heads/task-1/*` must NOT match `refs/heads/task-10/fix`.
        let pat = PolicyQueryExpr::RefMatches("refs/heads/task-1/*".to_owned());
        assert_eq!(pat.evaluate(&env), PolicyQueryDecision::Deny);
        env.ref_name = "refs/heads/task-1/fix".to_owned();
        assert_eq!(pat.evaluate(&env), PolicyQueryDecision::Allow);

        // `Deny` absorbs `And` unconditionally.
        let expr = PolicyQueryExpr::And(vec![
            PolicyQueryExpr::HasRole("maintainer".to_owned()),
            PolicyQueryExpr::Deny,
            PolicyQueryExpr::EpochAtLeast(1),
        ]);
        assert_eq!(expr.evaluate(&env), PolicyQueryDecision::Deny);

        // Positional read + replace round-trip and hash sensitivity.
        assert_eq!(expr.subexpr_at(&[1]), Some(&PolicyQueryExpr::Deny));
        let replaced = expr
            .replace_at(&[1], PolicyQueryExpr::Allow)
            .expect("replace at [1]");
        assert_ne!(expr.canonical_hash(), replaced.canonical_hash());
        assert_eq!(replaced.evaluate(&env), PolicyQueryDecision::Allow);
    }

    #[test]
    fn structural_limits_refuse_excessive_depth_and_operands() {
        let mut deep = PolicyQueryExpr::Allow;
        for _ in 0..=MAX_EXPR_DEPTH {
            deep = PolicyQueryExpr::FilterPushdown {
                relation: "r".to_owned(),
                predicate: Box::new(deep),
            };
        }
        assert!(matches!(
            deep.validate(),
            Err(PolicyAstRefusal::DepthExceeded { .. })
        ));

        let wide = PolicyQueryExpr::And(vec![PolicyQueryExpr::Allow; MAX_EXPR_OPERANDS + 1]);
        assert!(matches!(
            wide.validate(),
            Err(PolicyAstRefusal::OperandBudgetExceeded { .. })
        ));
    }
}
