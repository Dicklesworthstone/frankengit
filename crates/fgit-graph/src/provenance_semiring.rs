#![forbid(unsafe_code)]

//! Commutative Provenance Semirings (`frankengit-ltnen`,
//! `alien_cs_graveyard §8.9`, Green/Karvounarakis/Tannen).
//!
//! Annotates every graph/join tuple with a compact algebraic why-provenance
//! polynomial `(minimal_why_witness_ids, min_auth_epoch, generation_id)`:
//! - Join multiplication `⊗` merges witness sets (`∪`), binds `max(min_auth_epoch)`
//!   (requiring both inputs' authorization policy epochs), and preserves
//!   deterministic generation provenance.
//! - Union/projection addition `⊕` combines alternative derivations while
//!   absorbing subsumed supersets (`A ⊕ (A ⊗ B) = A`) in strict canonical order.
//!
//! Pure Rust `#![forbid(unsafe_code)]`, zero floating point, bounded pre-allocation.

use core::cmp::Ordering;
use std::collections::BTreeSet;

/// Maximum distinct witness IDs stored in a single provenance monomial.
pub const MAX_PROVENANCE_WITNESSES_PER_MONOMIAL: usize = 64;
/// Maximum minimal witness monomials stored in a single provenance polynomial.
pub const MAX_PROVENANCE_MONOMIALS_PER_TUPLE: usize = 16;

/// Stable dense identifier of an input edge/entity witness contributing to a
/// derived query tuple.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ProvenanceWitnessId(pub u64);

impl ProvenanceWitnessId {
    /// Constructs a stable provenance witness identifier.
    #[must_use]
    pub const fn new(id: u64) -> Self {
        Self(id)
    }
}

/// One conjunctive why-provenance derivation (a monomial in the provenance
/// semiring): the minimal set of input witness IDs whose joint presence derives
/// the tuple, together with the authorization epoch and generation binding.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProvenanceMonomial {
    /// Sorted, deduplicated witness IDs (`len <= MAX_PROVENANCE_WITNESSES_PER_MONOMIAL`).
    pub witness_ids: Vec<ProvenanceWitnessId>,
    /// Minimum authorization policy epoch justifying every input in this monomial.
    pub min_auth_epoch: u64,
    /// Immutable graph generation ID bound to this derivation.
    pub generation_id: u64,
    /// True if witness collection hit `MAX_PROVENANCE_WITNESSES_PER_MONOMIAL`
    /// and kept the canonical lexicographical prefix.
    pub truncated: bool,
}

impl ProvenanceMonomial {
    /// Multiplicative identity monomial `1` (zero witnesses required).
    #[must_use]
    pub const fn one(min_auth_epoch: u64, generation_id: u64) -> Self {
        Self {
            witness_ids: Vec::new(),
            min_auth_epoch,
            generation_id,
            truncated: false,
        }
    }

    /// Singleton witness monomial representing one authorized input tuple.
    #[must_use]
    pub fn singleton(
        witness_id: ProvenanceWitnessId,
        min_auth_epoch: u64,
        generation_id: u64,
    ) -> Self {
        Self {
            witness_ids: vec![witness_id],
            min_auth_epoch,
            generation_id,
            truncated: false,
        }
    }

    /// Conjunctive multiplication `self ⊗ other`: merges witness sets and takes
    /// `max(min_auth_epoch)` and `max(generation_id)`.
    #[must_use]
    pub fn mul(&self, other: &Self) -> Self {
        let mut set = BTreeSet::new();
        for &w in &self.witness_ids {
            set.insert(w);
        }
        for &w in &other.witness_ids {
            set.insert(w);
        }
        let truncated =
            self.truncated || other.truncated || set.len() > MAX_PROVENANCE_WITNESSES_PER_MONOMIAL;
        let witness_ids: Vec<ProvenanceWitnessId> = set
            .into_iter()
            .take(MAX_PROVENANCE_WITNESSES_PER_MONOMIAL)
            .collect();
        Self {
            witness_ids,
            min_auth_epoch: self.min_auth_epoch.max(other.min_auth_epoch),
            generation_id: self.generation_id.max(other.generation_id),
            truncated,
        }
    }

    /// Returns true iff `self` absorbs `other` in the PosBool/Why semiring
    /// (`self.witness_ids ⊆ other.witness_ids` with equal or stronger
    /// non-truncated coverage and `self.min_auth_epoch <= other.min_auth_epoch`
    /// and `self.generation_id == other.generation_id`).
    #[must_use]
    pub fn subsumes(&self, other: &Self) -> bool {
        if self.truncated && !other.truncated {
            return false;
        }
        if self.min_auth_epoch > other.min_auth_epoch || self.generation_id != other.generation_id {
            return false;
        }
        self.witness_ids
            .iter()
            .all(|w| other.witness_ids.binary_search(w).is_ok())
    }
}

impl Ord for ProvenanceMonomial {
    fn cmp(&self, other: &Self) -> Ordering {
        self.witness_ids
            .len()
            .cmp(&other.witness_ids.len())
            .then_with(|| self.witness_ids.cmp(&other.witness_ids))
            .then_with(|| self.min_auth_epoch.cmp(&other.min_auth_epoch))
            .then_with(|| self.generation_id.cmp(&other.generation_id))
            .then_with(|| self.truncated.cmp(&other.truncated))
    }
}

impl PartialOrd for ProvenanceMonomial {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

/// Canonical bounded element of the commutative Why-Provenance Semiring
/// `(K, ⊕, ⊗, 0, 1)`.
///
/// Stored as a sorted, absorption-minimized list of [`ProvenanceMonomial`]s
/// (`len <= MAX_PROVENANCE_MONOMIALS_PER_TUPLE`), guaranteeing deterministic
/// canonical representation independent of evaluation order.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ProvenancePolynomial {
    monomials: Vec<ProvenanceMonomial>,
    truncated_monomials: bool,
}

impl ProvenancePolynomial {
    /// Additive identity `0` (absent/unproven tuple; annihilates `⊗`).
    #[must_use]
    pub const fn zero() -> Self {
        Self {
            monomials: Vec::new(),
            truncated_monomials: false,
        }
    }

    /// Multiplicative identity `1` at `(min_auth_epoch, generation_id)`.
    #[must_use]
    pub fn one(min_auth_epoch: u64, generation_id: u64) -> Self {
        Self {
            monomials: vec![ProvenanceMonomial::one(min_auth_epoch, generation_id)],
            truncated_monomials: false,
        }
    }

    /// Singleton provenance polynomial for one authorized input edge/tuple.
    #[must_use]
    pub fn singleton(
        witness_id: ProvenanceWitnessId,
        min_auth_epoch: u64,
        generation_id: u64,
    ) -> Self {
        Self {
            monomials: vec![ProvenanceMonomial::singleton(
                witness_id,
                min_auth_epoch,
                generation_id,
            )],
            truncated_monomials: false,
        }
    }

    /// Returns true iff this element is the semiring zero `0`.
    #[must_use]
    pub const fn is_zero(&self) -> bool {
        self.monomials.is_empty()
    }

    /// Returns the canonical minimal why-witness monomials.
    #[must_use]
    pub fn monomials(&self) -> &[ProvenanceMonomial] {
        &self.monomials
    }

    /// Returns true if monomial count hit [`MAX_PROVENANCE_MONOMIALS_PER_TUPLE`].
    #[must_use]
    pub const fn is_truncated(&self) -> bool {
        self.truncated_monomials
    }

    /// Count of distinct witness IDs referenced across all minimal monomials.
    #[must_use]
    pub fn distinct_witness_count(&self) -> usize {
        let mut set = BTreeSet::new();
        for m in &self.monomials {
            for &w in &m.witness_ids {
                set.insert(w);
            }
        }
        set.len()
    }

    /// Minimum `min_auth_epoch` required by at least one derivation monomial
    /// (`0` if `is_zero()`).
    #[must_use]
    pub fn effective_min_auth_epoch(&self) -> u64 {
        self.monomials
            .iter()
            .map(|m| m.min_auth_epoch)
            .min()
            .unwrap_or(0)
    }

    /// Semiring addition `self ⊕ other` (union / alternative derivations) with
    /// absorption minimization (`A ⊕ (A ⊗ B) = A`).
    #[must_use]
    pub fn add(&self, other: &Self) -> Self {
        if self.is_zero() {
            return other.clone();
        }
        if other.is_zero() {
            return self.clone();
        }
        let mut combined = Vec::with_capacity(self.monomials.len() + other.monomials.len());
        combined.extend(self.monomials.iter().cloned());
        combined.extend(other.monomials.iter().cloned());
        canonicalize_monomials(
            combined,
            self.truncated_monomials || other.truncated_monomials,
        )
    }

    /// Semiring multiplication `self ⊗ other` (join combination), distributing
    /// over `⊕` and minimizing subsumed terms.
    #[must_use]
    pub fn mul(&self, other: &Self) -> Self {
        if self.is_zero() || other.is_zero() {
            return Self::zero();
        }
        let mut products = Vec::with_capacity(
            self.monomials
                .len()
                .saturating_mul(other.monomials.len())
                .min(MAX_PROVENANCE_MONOMIALS_PER_TUPLE.saturating_mul(4)),
        );
        for left in &self.monomials {
            for right in &other.monomials {
                products.push(left.mul(right));
            }
        }
        canonicalize_monomials(
            products,
            self.truncated_monomials || other.truncated_monomials,
        )
    }
}

fn canonicalize_monomials(
    mut candidates: Vec<ProvenanceMonomial>,
    mut truncated: bool,
) -> ProvenancePolynomial {
    candidates.sort();
    candidates.dedup();
    let mut minimal: Vec<ProvenanceMonomial> = Vec::with_capacity(candidates.len());
    for cand in candidates {
        if minimal.iter().any(|existing| existing.subsumes(&cand)) {
            continue;
        }
        minimal.push(cand);
    }
    if minimal.len() > MAX_PROVENANCE_MONOMIALS_PER_TUPLE {
        minimal.truncate(MAX_PROVENANCE_MONOMIALS_PER_TUPLE);
        truncated = true;
    }
    ProvenancePolynomial {
        monomials: minimal,
        truncated_monomials: truncated,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn w(id: u64, epoch: u64) -> ProvenancePolynomial {
        ProvenancePolynomial::singleton(ProvenanceWitnessId(id), epoch, 7)
    }

    #[test]
    fn semiring_satisfies_commutativity_associativity_distributivity_identities_and_absorption() {
        let a = w(1, 2);
        let b = w(2, 5);
        let c = w(3, 3);
        let zero = ProvenancePolynomial::zero();
        let one = ProvenancePolynomial::one(0, 7);

        // Identities & annihilator
        assert_eq!(a.add(&zero), a);
        assert_eq!(zero.add(&a), a);
        assert_eq!(a.mul(&one), a);
        assert_eq!(one.mul(&a), a);
        assert_eq!(a.mul(&zero), zero);
        assert_eq!(zero.mul(&a), zero);

        // Commutativity of ⊕ and ⊗
        assert_eq!(a.add(&b), b.add(&a));
        assert_eq!(a.mul(&b), b.mul(&a));

        // Associativity of ⊕ and ⊗
        assert_eq!(a.add(&b).add(&c), a.add(&b.add(&c)));
        assert_eq!(a.mul(&b).mul(&c), a.mul(&b.mul(&c)));

        // Distributivity: a ⊗ (b ⊕ c) == (a ⊗ b) ⊕ (a ⊗ c)
        assert_eq!(a.mul(&b.add(&c)), a.mul(&b).add(&a.mul(&c)));

        // Absorption: a ⊕ (a ⊗ b) == a (since a's epoch 2 <= max(2, 5) and {1} ⊆ {1, 2})
        let ab = a.mul(&b);
        assert_eq!(ab.monomials()[0].min_auth_epoch, 5);
        assert_eq!(a.add(&ab), a);
    }
}
