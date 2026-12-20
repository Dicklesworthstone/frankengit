#![forbid(unsafe_code)]

//! Worst-Case Optimal Joins (Leapfrog Triejoin, Veldhuizen / AGM Bound,
//! `frankengit-ltnen`, `alien_cs_graveyard §8.1`) paired with Commutative
//! Provenance Semirings (`§8.9`).
//!
//! # Scope & Acyclic Layer Contract (`AGENTS.md` §8 & §10)
//!
//! - **Acyclic `L2` boundary (`registries/crate_layers.tsv`):** `fgit-graph`
//!   (`L2`) NEVER depends on `fgit-policy` (`L2`). Instead, this module defines
//!   the pure [`TriePredicateFilter`] trait; `fgit-node` (`L4`) passes certified
//!   `fgit-policy` predicates (`A13`) into Leapfrog Triejoin.
//! - **Exact AGM theorem scope:** Worst-case Atserias–Grohe–Marx (AGM)
//!   optimality applies strictly to the **conjunctive equijoin** hypergraph.
//!   Non-equijoin inequalities (e.g. `revocation_epoch >= min_epoch`, time
//!   windows) are evaluated as certified pre-traversal or residual filters via
//!   [`TriePredicateFilter`].
//! - **Pre-traversal authorization invariant (`AGENTS.md` §8):** Unauthorized
//!   entities are filtered BEFORE constructing trie slices so they NEVER enter
//!   any iterator, NEVER perturb seek counts, and NEVER appear in provenance
//!   witnesses.

use core::fmt;
use std::collections::{BTreeMap, BTreeSet};
use std::time::Instant;

use crate::provenance_semiring::ProvenancePolynomial;

/// Default maximum galloping seeks permitted in one Leapfrog query.
pub const DEFAULT_MAX_LEAPFROG_SEEKS: u64 = 1_000_000;
/// Default maximum output tuples materialized in one join query.
pub const DEFAULT_MAX_JOIN_TUPLES: usize = 65_536;
/// Default wall-clock ceiling in milliseconds for one join query.
pub const DEFAULT_MAX_QUERY_WALL_MS: u64 = 10_000;
/// Cancellation check stride (poll cancellation every 1,024 leapfrog seeks).
pub const LEAPFROG_CANCEL_POLL_STRIDE: u64 = 1_024;
/// Maximum arity of a single relation trie.
pub const MAX_RELATION_ARITY: usize = 8;
/// Maximum variables in one conjunctive query.
pub const MAX_QUERY_VARIABLES: usize = 16;
/// Maximum input relations in one conjunctive query.
pub const MAX_QUERY_RELATIONS: usize = 16;

/// Join execution engine selector enabling isomorphism checks and instant
/// rollback (`AGENTS.md` §7).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum JoinEngineMode {
    /// Worst-case optimal Leapfrog Triejoin (default).
    #[default]
    Leapfrog,
    /// Explicit pairwise hash/nested-loop reference oracle for differential
    /// isomorphism verification and rollback.
    PairwiseReference,
}

impl JoinEngineMode {
    /// Stable lowercase identifier emitted in `frankengit.e2e.v1` receipts and CLI flags.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Leapfrog => "leapfrog",
            Self::PairwiseReference => "pairwise_reference",
        }
    }

    /// Parses a CLI `--join-engine` flag value.
    #[must_use]
    pub fn parse(token: &str) -> Option<Self> {
        match token {
            "leapfrog" => Some(Self::Leapfrog),
            "pairwise_reference" => Some(Self::PairwiseReference),
            _ => None,
        }
    }
}

/// Pre-allocation and runtime resource ceilings enforced inside every
/// `leapfrog_search()` loop.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct JoinBudgets {
    pub max_seeks: u64,
    pub max_output_tuples: usize,
    pub max_wall_ms: u64,
    /// When `true`, hitting `max_seeks` or `max_wall_ms` falls back to a
    /// bounded depth-limited scan and sets `fallback_activated = true` instead
    /// of returning `Err(GraphQueryBudgetExceeded)`.
    pub allow_bounded_fallback: bool,
    /// Maximum tuples emitted in bounded depth-limited fallback mode.
    pub fallback_tuple_cap: usize,
}

impl JoinBudgets {
    /// Const-compatible default budget ceilings.
    #[must_use]
    pub const fn default_budgets() -> Self {
        Self {
            max_seeks: DEFAULT_MAX_LEAPFROG_SEEKS,
            max_output_tuples: DEFAULT_MAX_JOIN_TUPLES,
            max_wall_ms: DEFAULT_MAX_QUERY_WALL_MS,
            allow_bounded_fallback: false,
            fallback_tuple_cap: 256,
        }
    }
}

impl Default for JoinBudgets {
    fn default() -> Self {
        Self::default_budgets()
    }
}

/// Typed refusal from Leapfrog Triejoin construction or execution.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum LeapfrogRefusal {
    /// Query arity, relation count, variable count, or projection is invalid.
    InvalidQuery(&'static str),
    /// Seek, output-tuple, or wall-clock budget exceeded fail-closed.
    GraphQueryBudgetExceeded {
        metric: &'static str,
        observed: u64,
        limit: u64,
    },
    /// Cooperative Asupersync cancellation observed during join execution.
    Cancelled,
}

impl fmt::Display for LeapfrogRefusal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidQuery(msg) => write!(f, "invalid conjunctive graph query: {msg}"),
            Self::GraphQueryBudgetExceeded {
                metric,
                observed,
                limit,
            } => write!(
                f,
                "graph join budget exceeded ({metric}: observed {observed} > limit {limit})"
            ),
            Self::Cancelled => f.write_str("graph join cancelled"),
        }
    }
}

impl core::error::Error for LeapfrogRefusal {}

/// Pure `L2` predicate-filter trait for pre-traversal authorization exclusion
/// (`AGENTS.md §8`) and certified non-equijoin residual predicates (`A13`
/// `fgit-policy` bridge in `fgit-node` `L4`).
pub trait TriePredicateFilter {
    /// Returns `true` iff `tuple` with `provenance` is authorized/permitted.
    fn permits_tuple(&self, tuple: &[u32], provenance: &ProvenancePolynomial) -> bool;
}

/// Permissive filter used when relations have already been pre-filtered by
/// canonical repository/principal authorization.
#[derive(Clone, Copy, Debug, Default)]
pub struct AllowAllPredicate;

impl TriePredicateFilter for AllowAllPredicate {
    fn permits_tuple(&self, _tuple: &[u32], _provenance: &ProvenancePolynomial) -> bool {
        true
    }
}

/// Pre-traversal entity allowlist filter rejecting any tuple referencing an
/// unauthorized dense entity ID BEFORE trie construction.
#[derive(Clone, Debug, Default)]
pub struct EntityAllowlistPredicate {
    allowed_entities: BTreeSet<u32>,
    min_auth_epoch: u64,
}

impl EntityAllowlistPredicate {
    /// Constructs a pre-traversal allowlist requiring every entity in a tuple
    /// to belong to `allowed_entities` and `provenance.effective_min_auth_epoch() >= min_auth_epoch`.
    #[must_use]
    pub const fn new(allowed_entities: BTreeSet<u32>, min_auth_epoch: u64) -> Self {
        Self {
            allowed_entities,
            min_auth_epoch,
        }
    }
}

impl TriePredicateFilter for EntityAllowlistPredicate {
    fn permits_tuple(&self, tuple: &[u32], provenance: &ProvenancePolynomial) -> bool {
        !provenance.is_zero()
            && provenance.effective_min_auth_epoch() >= self.min_auth_epoch
            && tuple.iter().all(|id| self.allowed_entities.contains(id))
    }
}

/// One authorized dense-integer input row annotated with its commutative
/// provenance semiring polynomial.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AnnotatedRow {
    pub values: Vec<u32>,
    pub provenance: ProvenancePolynomial,
}

impl AnnotatedRow {
    /// Constructs a row with dense integer columns and why-provenance.
    #[must_use]
    pub const fn new(values: Vec<u32>, provenance: ProvenancePolynomial) -> Self {
        Self { values, provenance }
    }
}

/// Compact CSR-compressed sorted dense-integer trie over fixed-arity `u32`
/// tuples with leaf [`ProvenancePolynomial`] annotations.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DenseTrie {
    arity: usize,
    /// `levels[depth]` holds strictly sorted keys for each parent group at `depth`.
    level_keys: Vec<Vec<u32>>,
    /// For `depth < arity - 1`, `child_offsets[depth]` has length `level_keys[depth].len() + 1`:
    /// key `i` at `depth` owns child slice `child_offsets[depth][i]..child_offsets[depth][i + 1]`
    /// in `level_keys[depth + 1]`.
    child_offsets: Vec<Vec<usize>>,
    /// Leaf provenance aligned 1-to-1 with `level_keys[arity - 1]`.
    leaf_provenance: Vec<ProvenancePolynomial>,
    tuple_count: usize,
}

impl DenseTrie {
    /// Builds a sorted, deduplicated [`DenseTrie`] from authorized rows.
    ///
    /// **Pre-traversal authorization invariant:** `filter` is evaluated BEFORE
    /// inserting any row into the trie; unauthorized rows NEVER enter the trie,
    /// NEVER increase cardinality or seek counts, and NEVER appear in witnesses.
    /// Duplicate identical tuples are merged with semiring addition `⊕`.
    pub fn from_authorized_rows(
        arity: usize,
        rows: &[AnnotatedRow],
        filter: &dyn TriePredicateFilter,
    ) -> Result<Self, LeapfrogRefusal> {
        if arity == 0 || arity > MAX_RELATION_ARITY {
            return Err(LeapfrogRefusal::InvalidQuery(
                "relation arity must be in 1..=8",
            ));
        }
        let mut dedup: BTreeMap<Vec<u32>, ProvenancePolynomial> = BTreeMap::new();
        for row in rows {
            if row.values.len() != arity {
                return Err(LeapfrogRefusal::InvalidQuery(
                    "input row length disagrees with relation arity",
                ));
            }
            if row.provenance.is_zero() || !filter.permits_tuple(&row.values, &row.provenance) {
                continue;
            }
            dedup
                .entry(row.values.clone())
                .and_modify(|existing| *existing = existing.add(&row.provenance))
                .or_insert_with(|| row.provenance.clone());
        }
        let sorted_rows: Vec<(Vec<u32>, ProvenancePolynomial)> = dedup.into_iter().collect();
        Ok(Self::build_from_sorted_unique(arity, &sorted_rows))
    }

    fn build_from_sorted_unique(
        arity: usize,
        sorted_rows: &[(Vec<u32>, ProvenancePolynomial)],
    ) -> Self {
        let mut level_keys: Vec<Vec<u32>> = vec![Vec::new(); arity];
        let mut child_offsets: Vec<Vec<usize>> =
            (0..arity.saturating_sub(1)).map(|_| vec![0]).collect();
        let mut leaf_provenance = Vec::with_capacity(sorted_rows.len());

        if !sorted_rows.is_empty() {
            build_trie_level(
                sorted_rows,
                0,
                arity,
                &mut level_keys,
                &mut child_offsets,
                &mut leaf_provenance,
            );
        }

        Self {
            arity,
            level_keys,
            child_offsets,
            leaf_provenance,
            tuple_count: sorted_rows.len(),
        }
    }

    /// Number of columns in each tuple.
    #[must_use]
    pub const fn arity(&self) -> usize {
        self.arity
    }

    /// Number of distinct authorized tuples stored in this trie.
    #[must_use]
    pub const fn len(&self) -> usize {
        self.tuple_count
    }

    /// True when the trie holds zero authorized tuples (`O(1)` short-circuit!).
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.tuple_count == 0
    }

    /// Returns a [`TrieIter`] over the root level (`depth == 0`).
    #[must_use]
    pub fn root_iter(&self) -> TrieIter<'_> {
        let keys = self.level_keys.first().map_or(&[][..], Vec::as_slice);
        TrieIter::new(keys, 0, keys.len())
    }

    /// Returns a [`TrieIter`] over the children of entry `parent_pos` at `parent_depth`.
    #[must_use]
    pub fn child_iter(&self, parent_depth: usize, parent_pos: usize) -> TrieIter<'_> {
        let offsets = &self.child_offsets[parent_depth];
        let start = offsets[parent_pos];
        let end = offsets[parent_pos + 1];
        TrieIter::new(&self.level_keys[parent_depth + 1], start, end)
    }

    /// Returns the leaf [`ProvenancePolynomial`] at leaf index `leaf_pos`.
    #[must_use]
    pub fn leaf_provenance(&self, leaf_pos: usize) -> &ProvenancePolynomial {
        &self.leaf_provenance[leaf_pos]
    }
}

fn build_trie_level(
    slice: &[(Vec<u32>, ProvenancePolynomial)],
    depth: usize,
    arity: usize,
    level_keys: &mut [Vec<u32>],
    child_offsets: &mut [Vec<usize>],
    leaf_provenance: &mut Vec<ProvenancePolynomial>,
) {
    if depth + 1 == arity {
        for (vals, prov) in slice {
            level_keys[depth].push(vals[depth]);
            leaf_provenance.push(prov.clone());
        }
        return;
    }
    let mut i = 0_usize;
    while i < slice.len() {
        let key = slice[i].0[depth];
        let mut j = i + 1;
        while j < slice.len() && slice[j].0[depth] == key {
            j += 1;
        }
        level_keys[depth].push(key);
        build_trie_level(
            &slice[i..j],
            depth + 1,
            arity,
            level_keys,
            child_offsets,
            leaf_provenance,
        );
        let child_end = level_keys[depth + 1].len();
        child_offsets[depth].push(child_end);
        i = j;
    }
}

/// Zero-allocation sorted cursor with exponential galloping `seek(target)`
/// (`O(log(gap))` per hop).
#[derive(Clone, Debug)]
pub struct TrieIter<'a> {
    keys: &'a [u32],
    pos: usize,
    end: usize,
}

impl<'a> TrieIter<'a> {
    /// Creates an iterator over `keys[start..end]`.
    #[must_use]
    pub const fn new(keys: &'a [u32], start: usize, end: usize) -> Self {
        Self {
            keys,
            pos: start,
            end,
        }
    }

    /// True iff no keys remain in this level slice.
    #[must_use]
    pub const fn at_end(&self) -> bool {
        self.pos >= self.end
    }

    /// Current sorted key (caller must check `!self.at_end()`).
    #[must_use]
    pub const fn key(&self) -> u32 {
        self.keys[self.pos]
    }

    /// Global index within the trie level (used for O(1) child descent / leaf lookup).
    #[must_use]
    pub const fn position(&self) -> usize {
        self.pos
    }

    /// Advances by one position.
    pub const fn next(&mut self) {
        if self.pos < self.end {
            self.pos += 1;
        }
    }

    /// Exponential galloping seek to the first key `>= target` in `O(log(gap))`.
    /// Returns the number of comparison steps performed.
    pub fn seek(&mut self, target: u32) -> u64 {
        if self.pos >= self.end {
            return 1;
        }
        if self.keys[self.pos] >= target {
            return 1;
        }
        // Exponential doubling probe: 1, 2, 4, 8, ...
        let mut step = 1_usize;
        let mut lo = self.pos;
        let mut hi = self.pos.saturating_add(step).min(self.end);
        let mut ops = 1_u64;
        while hi < self.end && self.keys[hi] < target {
            lo = hi;
            step = step.saturating_mul(2);
            hi = self.pos.saturating_add(step).min(self.end);
            ops = ops.saturating_add(1);
        }
        // Binary search on (lo..hi) for first index with keys[idx] >= target.
        let mut left = lo + 1;
        let mut right = hi;
        while left < right {
            let mid = left + (right - left) / 2;
            ops = ops.saturating_add(1);
            if self.keys[mid] < target {
                left = mid + 1;
            } else {
                right = mid;
            }
        }
        self.pos = left;
        ops
    }
}

/// Runtime budget, seek counter, and cooperative cancellation tracker shared
/// across one join execution.
struct JoinExecutionGuard<'a> {
    budgets: JoinBudgets,
    started: Instant,
    seeks: u64,
    next_cancel_check: u64,
    is_cancelled: &'a dyn Fn() -> bool,
}

impl<'a> JoinExecutionGuard<'a> {
    fn new(budgets: JoinBudgets, is_cancelled: &'a dyn Fn() -> bool) -> Self {
        Self {
            budgets,
            started: Instant::now(),
            seeks: 0,
            next_cancel_check: LEAPFROG_CANCEL_POLL_STRIDE,
            is_cancelled,
        }
    }

    fn charge_seeks(&mut self, delta: u64) -> Result<(), LeapfrogRefusal> {
        self.seeks = self.seeks.saturating_add(delta.max(1));
        if self.seeks > self.budgets.max_seeks {
            return Err(LeapfrogRefusal::GraphQueryBudgetExceeded {
                metric: "seeks",
                observed: self.seeks,
                limit: self.budgets.max_seeks,
            });
        }
        if self.seeks >= self.next_cancel_check {
            self.next_cancel_check = self.seeks.saturating_add(LEAPFROG_CANCEL_POLL_STRIDE);
            if (self.is_cancelled)() {
                return Err(LeapfrogRefusal::Cancelled);
            }
            let elapsed_ms = u64::try_from(self.started.elapsed().as_millis()).unwrap_or(u64::MAX);
            if elapsed_ms > self.budgets.max_wall_ms {
                return Err(LeapfrogRefusal::GraphQueryBudgetExceeded {
                    metric: "wall_ms",
                    observed: elapsed_ms,
                    limit: self.budgets.max_wall_ms,
                });
            }
        }
        Ok(())
    }

    fn check_cancelled_now(&self) -> Result<(), LeapfrogRefusal> {
        if (self.is_cancelled)() {
            return Err(LeapfrogRefusal::Cancelled);
        }
        Ok(())
    }
}

/// Single-variable `k`-way Leapfrog intersection over sorted [`TrieIter`]s
/// with `O(1)` empty-relation short-circuit.
struct LeapfrogLevelJoin<'a> {
    /// `(relation_slot, iterator)` sorted by current key.
    iters: Vec<(usize, TrieIter<'a>)>,
    /// Cyclic index of the iterator currently holding the minimum key.
    p: usize,
    at_end: bool,
}

impl<'a> LeapfrogLevelJoin<'a> {
    fn init(
        mut iters: Vec<(usize, TrieIter<'a>)>,
        guard: &mut JoinExecutionGuard<'_>,
    ) -> Result<Self, LeapfrogRefusal> {
        // O(1) empty-relation short-circuit: any empty slice empties the entire join!
        if iters.is_empty() || iters.iter().any(|(_, it)| it.at_end()) {
            return Ok(Self {
                iters,
                p: 0,
                at_end: true,
            });
        }
        iters.sort_by_key(|(slot, it)| (it.key(), *slot));
        let mut join = Self {
            iters,
            p: 0,
            at_end: false,
        };
        join.leapfrog_search(guard)?;
        Ok(join)
    }

    fn leapfrog_search(
        &mut self,
        guard: &mut JoinExecutionGuard<'_>,
    ) -> Result<(), LeapfrogRefusal> {
        let k = self.iters.len();
        if k == 0 {
            self.at_end = true;
            return Ok(());
        }
        let mut max_key = self.iters[(self.p + k - 1) % k].1.key();
        loop {
            let cur_key = self.iters[self.p].1.key();
            if cur_key == max_key {
                return Ok(());
            }
            let cost = self.iters[self.p].1.seek(max_key);
            guard.charge_seeks(cost)?;
            if self.iters[self.p].1.at_end() {
                self.at_end = true;
                return Ok(());
            }
            max_key = self.iters[self.p].1.key();
            self.p = (self.p + 1) % k;
        }
    }

    fn next(&mut self, guard: &mut JoinExecutionGuard<'_>) -> Result<(), LeapfrogRefusal> {
        if self.at_end {
            return Ok(());
        }
        self.iters[self.p].1.next();
        guard.charge_seeks(1)?;
        if self.iters[self.p].1.at_end() {
            self.at_end = true;
            return Ok(());
        }
        self.p = (self.p + 1) % self.iters.len();
        self.leapfrog_search(guard)
    }

    fn key(&self) -> u32 {
        self.iters[self.p].1.key()
    }
}

/// One relation binding in a [`ConjunctiveQuery`]: maps each column of an
/// authorized row table to a query variable index `0..num_variables`.
#[derive(Clone, Debug)]
pub struct QueryRelation {
    pub name: String,
    pub var_columns: Vec<usize>,
    pub rows: Vec<AnnotatedRow>,
}

/// Multi-way conjunctive equijoin query over dense integer relations.
#[derive(Clone, Debug)]
pub struct ConjunctiveQuery {
    pub num_variables: usize,
    /// Variables projected into the sorted output tuples (in order).
    pub output_variables: Vec<usize>,
    pub relations: Vec<QueryRelation>,
}

/// Structured `frankengit.e2e.v1`-compatible telemetry receipt emitted for
/// every join query execution.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct JoinTelemetryReceipt {
    pub join_engine: JoinEngineMode,
    pub seeks: u64,
    pub output_tuples: usize,
    pub why_witness_count: usize,
    pub elapsed_us: u64,
    pub variable_order: Vec<usize>,
    pub fallback_activated: bool,
}

impl JoinTelemetryReceipt {
    /// Deterministic `frankengit.e2e.v1` JSON line for structured logging.
    #[must_use]
    pub fn to_ndjson(&self) -> String {
        let var_list: Vec<String> = self
            .variable_order
            .iter()
            .map(ToString::to_string)
            .collect();
        format!(
            "{{\"schema\":\"frankengit.e2e.v1\",\"schema_version\":1,\"kind\":\"graph_join\",\"join_engine\":\"{}\",\"seeks\":{},\"output_tuples\":{},\"why_witness_count\":{},\"elapsed_us\":{},\"variable_order\":[{}],\"fallback_activated\":{},\"orphans\":[],\"obligations_outstanding\":0}}",
            self.join_engine.as_str(),
            self.seeks,
            self.output_tuples,
            self.why_witness_count,
            self.elapsed_us,
            var_list.join(","),
            self.fallback_activated,
        )
    }
}

/// Complete sorted, provenance-annotated result of a conjunctive join query.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct JoinQueryResult {
    /// Sorted unique projected tuples paired with their why-provenance polynomial.
    pub tuples: Vec<(Vec<u32>, ProvenancePolynomial)>,
    pub telemetry: JoinTelemetryReceipt,
}

/// Executes a [`ConjunctiveQuery`] using either [`JoinEngineMode::Leapfrog`]
/// (AGM worst-case optimal Leapfrog Triejoin) or
/// [`JoinEngineMode::PairwiseReference`] (reference comparison oracle),
/// enforcing:
/// - pre-traversal authorization filtering (`input_filter`) BEFORE trie build;
/// - optional certified residual filtering (`residual_filter`) on output bindings;
/// - deterministic canonical variable ordering `(smallest_cardinality_trie, var_id)`;
/// - `O(1)` empty-relation short-circuit;
/// - seek/tuple/wall-ms budgets and `1,024`-seek cooperative cancellation.
pub fn execute_conjunctive_join(
    query: &ConjunctiveQuery,
    mode: JoinEngineMode,
    budgets: JoinBudgets,
    input_filter: &dyn TriePredicateFilter,
    residual_filter: &dyn TriePredicateFilter,
    is_cancelled: &dyn Fn() -> bool,
) -> Result<JoinQueryResult, LeapfrogRefusal> {
    validate_query(query)?;
    if is_cancelled() {
        return Err(LeapfrogRefusal::Cancelled);
    }
    let started = Instant::now();

    // 1. Pre-traversal authorization filter & self-join diagonal filtering BEFORE trie build.
    let mut authorized_relations: Vec<(Vec<usize>, Vec<AnnotatedRow>)> =
        Vec::with_capacity(query.relations.len());
    for rel in &query.relations {
        let (dedup_vars, filtered_rows) = filter_and_normalize_relation(rel, input_filter)?;
        // O(1) empty-relation short-circuit: if ANY authorized relation is empty,
        // the entire conjunctive join is empty with ZERO seeks!
        if filtered_rows.is_empty() {
            let elapsed_us = u64::try_from(started.elapsed().as_micros()).unwrap_or(u64::MAX);
            return Ok(JoinQueryResult {
                tuples: Vec::new(),
                telemetry: JoinTelemetryReceipt {
                    join_engine: mode,
                    seeks: 0,
                    output_tuples: 0,
                    why_witness_count: 0,
                    elapsed_us,
                    variable_order: (0..query.num_variables).collect(),
                    fallback_activated: false,
                },
            });
        }
        authorized_relations.push((dedup_vars, filtered_rows));
    }

    // 2. Deterministic canonical variable order: (smallest_cardinality_trie_covering_var, var_id).
    let var_order = compute_canonical_variable_order(query.num_variables, &authorized_relations);

    match mode {
        JoinEngineMode::Leapfrog => {
            let res = run_leapfrog_engine(
                query,
                &authorized_relations,
                &var_order,
                budgets,
                residual_filter,
                is_cancelled,
                started,
            );
            match res {
                Ok(ok) => Ok(ok),
                Err(LeapfrogRefusal::GraphQueryBudgetExceeded {
                    metric: "seeks" | "wall_ms",
                    ..
                }) if budgets.allow_bounded_fallback && budgets.fallback_tuple_cap > 0 => {
                    run_bounded_fallback_scan(
                        query,
                        &authorized_relations,
                        &var_order,
                        budgets,
                        residual_filter,
                        is_cancelled,
                        started,
                    )
                }
                Err(err) => Err(err),
            }
        }
        JoinEngineMode::PairwiseReference => run_pairwise_reference_engine(
            query,
            &authorized_relations,
            &var_order,
            budgets,
            residual_filter,
            is_cancelled,
            started,
        ),
    }
}

fn validate_query(query: &ConjunctiveQuery) -> Result<(), LeapfrogRefusal> {
    if query.num_variables == 0 || query.num_variables > MAX_QUERY_VARIABLES {
        return Err(LeapfrogRefusal::InvalidQuery(
            "num_variables must be in 1..=16",
        ));
    }
    if query.relations.is_empty() || query.relations.len() > MAX_QUERY_RELATIONS {
        return Err(LeapfrogRefusal::InvalidQuery(
            "relations count must be in 1..=16",
        ));
    }
    if query.output_variables.is_empty() {
        return Err(LeapfrogRefusal::InvalidQuery(
            "output_variables must be non-empty",
        ));
    }
    for &v in &query.output_variables {
        if v >= query.num_variables {
            return Err(LeapfrogRefusal::InvalidQuery(
                "output variable index out of range",
            ));
        }
    }
    let mut covered = vec![false; query.num_variables];
    for rel in &query.relations {
        if rel.var_columns.is_empty() || rel.var_columns.len() > MAX_RELATION_ARITY {
            return Err(LeapfrogRefusal::InvalidQuery(
                "relation column count must be in 1..=8",
            ));
        }
        for &v in &rel.var_columns {
            if v >= query.num_variables {
                return Err(LeapfrogRefusal::InvalidQuery(
                    "relation variable index out of range",
                ));
            }
            covered[v] = true;
        }
    }
    if covered.iter().any(|&c| !c) {
        return Err(LeapfrogRefusal::InvalidQuery(
            "every query variable must appear in at least one relation",
        ));
    }
    Ok(())
}

/// Applies pre-traversal `input_filter` and enforces intra-relation diagonal
/// equality when a relation repeats a variable (e.g. `R(x, x)`).
fn filter_and_normalize_relation(
    rel: &QueryRelation,
    input_filter: &dyn TriePredicateFilter,
) -> Result<(Vec<usize>, Vec<AnnotatedRow>), LeapfrogRefusal> {
    let arity = rel.var_columns.len();
    let mut unique_vars: Vec<usize> = Vec::with_capacity(arity);
    let mut col_source_indices: Vec<usize> = Vec::with_capacity(arity);
    let mut equality_constraints: Vec<(usize, usize)> = Vec::new();
    for (col_idx, &var) in rel.var_columns.iter().enumerate() {
        if let Some(pos) = unique_vars.iter().position(|&v| v == var) {
            equality_constraints.push((col_source_indices[pos], col_idx));
        } else {
            unique_vars.push(var);
            col_source_indices.push(col_idx);
        }
    }

    let mut filtered = Vec::new();
    for row in &rel.rows {
        if row.values.len() != arity {
            return Err(LeapfrogRefusal::InvalidQuery(
                "relation row length does not match var_columns",
            ));
        }
        if row.provenance.is_zero() || !input_filter.permits_tuple(&row.values, &row.provenance) {
            continue;
        }
        if equality_constraints
            .iter()
            .any(|&(a, b)| row.values[a] != row.values[b])
        {
            continue;
        }
        let projected: Vec<u32> = col_source_indices
            .iter()
            .map(|&idx| row.values[idx])
            .collect();
        filtered.push(AnnotatedRow::new(projected, row.provenance.clone()));
    }
    Ok((unique_vars, filtered))
}

fn compute_canonical_variable_order(
    num_variables: usize,
    relations: &[(Vec<usize>, Vec<AnnotatedRow>)],
) -> Vec<usize> {
    let mut scored: Vec<(usize, usize)> = Vec::with_capacity(num_variables);
    for var in 0..num_variables {
        let min_card = relations
            .iter()
            .filter(|(vars, _)| vars.contains(&var))
            .map(|(_, rows)| rows.len())
            .min()
            .unwrap_or(usize::MAX);
        scored.push((min_card, var));
    }
    scored.sort_unstable();
    scored.into_iter().map(|(_, var)| var).collect()
}

struct OrderedTrieRelation {
    /// Variable order positions `0..num_variables` in strictly ascending order.
    var_depths: Vec<usize>,
    trie: DenseTrie,
}

fn run_leapfrog_engine(
    query: &ConjunctiveQuery,
    authorized_relations: &[(Vec<usize>, Vec<AnnotatedRow>)],
    var_order: &[usize],
    budgets: JoinBudgets,
    residual_filter: &dyn TriePredicateFilter,
    is_cancelled: &dyn Fn() -> bool,
    started: Instant,
) -> Result<JoinQueryResult, LeapfrogRefusal> {
    let mut depth_of_var = vec![0_usize; query.num_variables];
    for (depth, &var) in var_order.iter().enumerate() {
        depth_of_var[var] = depth;
    }

    // Build CSR DenseTries permuted into global `var_order`.
    let mut ordered_tries: Vec<OrderedTrieRelation> =
        Vec::with_capacity(authorized_relations.len());
    for (rel_vars, rows) in authorized_relations {
        let mut perm: Vec<(usize, usize)> = rel_vars
            .iter()
            .enumerate()
            .map(|(orig_col, &var)| (depth_of_var[var], orig_col))
            .collect();
        perm.sort_by_key(|&(d, _)| d);
        let var_depths: Vec<usize> = perm.iter().map(|&(d, _)| d).collect();
        let permuted_rows: Vec<AnnotatedRow> = rows
            .iter()
            .map(|row| {
                let vals = perm.iter().map(|&(_, col)| row.values[col]).collect();
                AnnotatedRow::new(vals, row.provenance.clone())
            })
            .collect();
        let trie =
            DenseTrie::from_authorized_rows(var_depths.len(), &permuted_rows, &AllowAllPredicate)?;
        ordered_tries.push(OrderedTrieRelation { var_depths, trie });
    }

    let mut ctx = LeapfrogSearchCtx {
        query,
        var_order,
        relations: &ordered_tries,
        binding_by_var: vec![0_u32; query.num_variables],
        residual_filter,
        output_map: BTreeMap::new(),
        guard: JoinExecutionGuard::new(budgets, is_cancelled),
    };

    // State per relation: `(current_trie_level, active_iter_or_leaf_pos)`.
    let initial_iters: Vec<TrieIter<'_>> =
        ordered_tries.iter().map(|r| r.trie.root_iter()).collect();
    let initial_levels = vec![0_usize; ordered_tries.len()];
    let initial_leaf_pos = vec![0_usize; ordered_tries.len()];

    leapfrog_recurse(
        0,
        &initial_levels,
        &initial_iters,
        &initial_leaf_pos,
        &mut ctx,
    )?;

    Ok(finalize_result(
        JoinEngineMode::Leapfrog,
        ctx.output_map,
        ctx.guard.seeks,
        var_order.to_vec(),
        false,
        started,
    ))
}

struct LeapfrogSearchCtx<'a> {
    query: &'a ConjunctiveQuery,
    var_order: &'a [usize],
    relations: &'a [OrderedTrieRelation],
    binding_by_var: Vec<u32>,
    residual_filter: &'a dyn TriePredicateFilter,
    output_map: BTreeMap<Vec<u32>, ProvenancePolynomial>,
    guard: JoinExecutionGuard<'a>,
}

fn leapfrog_recurse<'a>(
    depth: usize,
    rel_levels: &[usize],
    rel_iters: &[TrieIter<'a>],
    rel_leaf_pos: &[usize],
    ctx: &mut LeapfrogSearchCtx<'a>,
) -> Result<(), LeapfrogRefusal> {
    if depth == ctx.query.num_variables {
        ctx.guard.check_cancelled_now()?;
        let mut combined_prov: Option<ProvenancePolynomial> = None;
        for (rel_idx, rel) in ctx.relations.iter().enumerate() {
            let prov = rel.trie.leaf_provenance(rel_leaf_pos[rel_idx]);
            combined_prov = Some(match combined_prov {
                None => prov.clone(),
                Some(acc) => acc.mul(prov),
            });
        }
        let Some(prov) = combined_prov else {
            return Ok(());
        };
        if prov.is_zero()
            || !ctx
                .residual_filter
                .permits_tuple(&ctx.binding_by_var, &prov)
        {
            return Ok(());
        }
        let projected: Vec<u32> = ctx
            .query
            .output_variables
            .iter()
            .map(|&v| ctx.binding_by_var[v])
            .collect();
        if !ctx.output_map.contains_key(&projected)
            && ctx.output_map.len() >= ctx.guard.budgets.max_output_tuples
        {
            return Err(LeapfrogRefusal::GraphQueryBudgetExceeded {
                metric: "output_tuples",
                observed: u64::try_from(ctx.output_map.len().saturating_add(1)).unwrap_or(u64::MAX),
                limit: u64::try_from(ctx.guard.budgets.max_output_tuples).unwrap_or(u64::MAX),
            });
        }
        ctx.output_map
            .entry(projected)
            .and_modify(|existing| *existing = existing.add(&prov))
            .or_insert(prov);
        return Ok(());
    }

    let var_id = ctx.var_order[depth];
    let mut participating: Vec<(usize, TrieIter<'a>)> = Vec::new();
    for (rel_idx, rel) in ctx.relations.iter().enumerate() {
        let lvl = rel_levels[rel_idx];
        if lvl < rel.var_depths.len() && rel.var_depths[lvl] == depth {
            participating.push((rel_idx, rel_iters[rel_idx].clone()));
        }
    }

    let mut level_join = LeapfrogLevelJoin::init(participating, &mut ctx.guard)?;
    let mut next_levels = rel_levels.to_vec();
    let mut next_iters = rel_iters.to_vec();
    let mut next_leaf_pos = rel_leaf_pos.to_vec();

    while !level_join.at_end {
        ctx.binding_by_var[var_id] = level_join.key();
        for &(rel_idx, ref it) in &level_join.iters {
            let lvl = rel_levels[rel_idx];
            let pos = it.position();
            if lvl + 1 < ctx.relations[rel_idx].trie.arity() {
                next_levels[rel_idx] = lvl + 1;
                next_iters[rel_idx] = ctx.relations[rel_idx].trie.child_iter(lvl, pos);
            } else {
                next_levels[rel_idx] = lvl + 1;
                next_leaf_pos[rel_idx] = pos;
            }
        }
        leapfrog_recurse(depth + 1, &next_levels, &next_iters, &next_leaf_pos, ctx)?;
        level_join.next(&mut ctx.guard)?;
    }

    Ok(())
}

/// Classical pairwise join oracle over the exact same pre-authorized input
/// relations and commutative provenance semiring.
fn run_pairwise_reference_engine(
    query: &ConjunctiveQuery,
    authorized_relations: &[(Vec<usize>, Vec<AnnotatedRow>)],
    var_order: &[usize],
    budgets: JoinBudgets,
    residual_filter: &dyn TriePredicateFilter,
    is_cancelled: &dyn Fn() -> bool,
    started: Instant,
) -> Result<JoinQueryResult, LeapfrogRefusal> {
    let mut guard = JoinExecutionGuard::new(budgets, is_cancelled);

    // Seed intermediate table from relation 0.
    let (first_vars, first_rows) = &authorized_relations[0];
    let mut bound_vars: Vec<usize> = first_vars.clone();
    let mut intermediate: Vec<(Vec<u32>, ProvenancePolynomial)> = Vec::new();
    {
        let mut dedup: BTreeMap<Vec<u32>, ProvenancePolynomial> = BTreeMap::new();
        for row in first_rows {
            dedup
                .entry(row.values.clone())
                .and_modify(|e| *e = e.add(&row.provenance))
                .or_insert_with(|| row.provenance.clone());
        }
        intermediate.extend(dedup);
    }

    // Sequentially hash-join each remaining relation into `intermediate`.
    for (rel_vars, rel_rows) in authorized_relations.iter().skip(1) {
        guard.check_cancelled_now()?;
        let mut shared_pairs: Vec<(usize, usize)> = Vec::new();
        let mut new_right_cols: Vec<(usize, usize)> = Vec::new();
        for (r_col, &var) in rel_vars.iter().enumerate() {
            if let Some(l_col) = bound_vars.iter().position(|&bv| bv == var) {
                shared_pairs.push((l_col, r_col));
            } else {
                new_right_cols.push((r_col, var));
            }
        }

        // Index right relation by shared join key (sorted BTreeMap for determinism).
        let mut right_index: BTreeMap<Vec<u32>, Vec<(Vec<u32>, ProvenancePolynomial)>> =
            BTreeMap::new();
        {
            let mut dedup_r: BTreeMap<Vec<u32>, ProvenancePolynomial> = BTreeMap::new();
            for row in rel_rows {
                dedup_r
                    .entry(row.values.clone())
                    .and_modify(|e| *e = e.add(&row.provenance))
                    .or_insert_with(|| row.provenance.clone());
            }
            for (vals, prov) in dedup_r {
                let key: Vec<u32> = shared_pairs.iter().map(|&(_, r_col)| vals[r_col]).collect();
                right_index.entry(key).or_default().push((vals, prov));
            }
        }

        let mut next_intermediate: Vec<(Vec<u32>, ProvenancePolynomial)> = Vec::new();
        for (left_vals, left_prov) in &intermediate {
            guard.charge_seeks(1)?;
            let key: Vec<u32> = shared_pairs
                .iter()
                .map(|&(l_col, _)| left_vals[l_col])
                .collect();
            let Some(matches) = right_index.get(&key) else {
                continue;
            };
            for (right_vals, right_prov) in matches {
                guard.charge_seeks(1)?;
                let mut merged = Vec::with_capacity(left_vals.len() + new_right_cols.len());
                merged.extend_from_slice(left_vals);
                for &(r_col, _) in &new_right_cols {
                    merged.push(right_vals[r_col]);
                }
                next_intermediate.push((merged, left_prov.mul(right_prov)));
            }
        }
        for &(_, var) in &new_right_cols {
            bound_vars.push(var);
        }
        intermediate = next_intermediate;
    }

    // Project onto `query.output_variables` and apply `residual_filter`.
    let mut output_map: BTreeMap<Vec<u32>, ProvenancePolynomial> = BTreeMap::new();
    let mut full_binding = vec![0_u32; query.num_variables];
    for (vals, prov) in intermediate {
        for (col, &var) in bound_vars.iter().enumerate() {
            full_binding[var] = vals[col];
        }
        if prov.is_zero() || !residual_filter.permits_tuple(&full_binding, &prov) {
            continue;
        }
        let projected: Vec<u32> = query
            .output_variables
            .iter()
            .map(|&v| full_binding[v])
            .collect();
        if !output_map.contains_key(&projected)
            && output_map.len() >= guard.budgets.max_output_tuples
        {
            return Err(LeapfrogRefusal::GraphQueryBudgetExceeded {
                metric: "output_tuples",
                observed: u64::try_from(output_map.len().saturating_add(1)).unwrap_or(u64::MAX),
                limit: u64::try_from(guard.budgets.max_output_tuples).unwrap_or(u64::MAX),
            });
        }
        output_map
            .entry(projected)
            .and_modify(|existing| *existing = existing.add(&prov))
            .or_insert(prov);
    }

    Ok(finalize_result(
        JoinEngineMode::PairwiseReference,
        output_map,
        guard.seeks,
        var_order.to_vec(),
        false,
        started,
    ))
}

/// Bounded depth-limited fallback scan activated only when
/// `budgets.allow_bounded_fallback == true` and Leapfrog hit a seek/wall limit.
fn run_bounded_fallback_scan(
    query: &ConjunctiveQuery,
    authorized_relations: &[(Vec<usize>, Vec<AnnotatedRow>)],
    var_order: &[usize],
    budgets: JoinBudgets,
    residual_filter: &dyn TriePredicateFilter,
    is_cancelled: &dyn Fn() -> bool,
    started: Instant,
) -> Result<JoinQueryResult, LeapfrogRefusal> {
    let cap = budgets.fallback_tuple_cap;
    let capped_relations: Vec<(Vec<usize>, Vec<AnnotatedRow>)> = authorized_relations
        .iter()
        .map(|(vars, rows)| (vars.clone(), rows.iter().take(cap).cloned().collect()))
        .collect();
    let fallback_budgets = JoinBudgets {
        max_seeks: (cap as u64).saturating_mul(cap as u64).max(1_024),
        max_output_tuples: cap.min(budgets.max_output_tuples),
        max_wall_ms: budgets.max_wall_ms.max(1_000),
        allow_bounded_fallback: false,
        fallback_tuple_cap: cap,
    };
    let mut res = run_pairwise_reference_engine(
        query,
        &capped_relations,
        var_order,
        fallback_budgets,
        residual_filter,
        is_cancelled,
        started,
    )?;
    res.telemetry.join_engine = JoinEngineMode::Leapfrog;
    res.telemetry.fallback_activated = true;
    Ok(res)
}

fn finalize_result(
    mode: JoinEngineMode,
    output_map: BTreeMap<Vec<u32>, ProvenancePolynomial>,
    seeks: u64,
    variable_order: Vec<usize>,
    fallback_activated: bool,
    started: Instant,
) -> JoinQueryResult {
    let tuples: Vec<(Vec<u32>, ProvenancePolynomial)> = output_map.into_iter().collect();
    let why_witness_count: usize = tuples.iter().map(|(_, p)| p.distinct_witness_count()).sum();
    let elapsed_us = u64::try_from(started.elapsed().as_micros()).unwrap_or(u64::MAX);
    JoinQueryResult {
        telemetry: JoinTelemetryReceipt {
            join_engine: mode,
            seeks,
            output_tuples: tuples.len(),
            why_witness_count,
            elapsed_us,
            variable_order,
            fallback_activated,
        },
        tuples,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::provenance_semiring::ProvenanceWitnessId;

    fn row(vals: &[u32], wid: u64, epoch: u64) -> AnnotatedRow {
        AnnotatedRow::new(
            vals.to_vec(),
            ProvenancePolynomial::singleton(ProvenanceWitnessId(wid), epoch, 1),
        )
    }

    #[test]
    fn galloping_seek_matches_binary_search_for_all_gaps() {
        let keys: Vec<u32> = (0..500_u32).map(|i| i * 3 + 1).collect();
        for target in [0, 1, 2, 10, 99, 750, 1498, 1500, 9999] {
            let mut it = TrieIter::new(&keys, 0, keys.len());
            let _ = it.seek(target);
            let expected = keys.partition_point(|&k| k < target);
            if expected == keys.len() {
                assert!(it.at_end());
            } else {
                assert!(!it.at_end());
                assert_eq!(it.key(), keys[expected]);
            }
        }
    }

    #[test]
    fn empty_relation_short_circuits_in_o1_with_zero_seeks() {
        let query = ConjunctiveQuery {
            num_variables: 3,
            output_variables: vec![0, 1, 2],
            relations: vec![
                QueryRelation {
                    name: "R".into(),
                    var_columns: vec![0, 1],
                    rows: vec![row(&[1, 2], 10, 1)],
                },
                QueryRelation {
                    name: "S".into(),
                    var_columns: vec![1, 2],
                    rows: Vec::new(),
                },
                QueryRelation {
                    name: "T".into(),
                    var_columns: vec![2, 0],
                    rows: vec![row(&[3, 1], 30, 1)],
                },
            ],
        };
        let res = execute_conjunctive_join(
            &query,
            JoinEngineMode::Leapfrog,
            JoinBudgets::default(),
            &AllowAllPredicate,
            &AllowAllPredicate,
            &|| false,
        )
        .unwrap();
        assert!(res.tuples.is_empty());
        assert_eq!(res.telemetry.seeks, 0);
    }

    #[test]
    fn bounded_fallback_never_relaxes_the_output_limit_or_retries_tuple_exhaustion() {
        let query = ConjunctiveQuery {
            num_variables: 1,
            output_variables: vec![0],
            relations: vec![QueryRelation {
                name: "R".into(),
                var_columns: vec![0],
                rows: vec![row(&[1], 10, 1), row(&[2], 20, 1)],
            }],
        };
        let run = |max_seeks, max_output_tuples, fallback_tuple_cap| {
            execute_conjunctive_join(
                &query,
                JoinEngineMode::Leapfrog,
                JoinBudgets {
                    max_seeks,
                    max_output_tuples,
                    allow_bounded_fallback: true,
                    fallback_tuple_cap,
                    ..JoinBudgets::default()
                },
                &AllowAllPredicate,
                &AllowAllPredicate,
                &|| false,
            )
        };
        let exact = run(100, 2, 2).expect("both tuples fit");
        assert!(!exact.telemetry.fallback_activated);
        let retry = run(0, 2, 2).expect("seek exhaustion permits the bounded scan");
        assert!(retry.telemetry.fallback_activated);
        assert_eq!(retry.tuples, exact.tuples);
        assert!(matches!(
            run(0, 2, 0),
            Err(LeapfrogRefusal::GraphQueryBudgetExceeded {
                metric: "seeks",
                ..
            })
        ));
        // Truncating R to one row would hide the second output. A zero
        // allowance can also occur after an earlier pattern fills the report.
        for (seeks, limit, cap) in [(100, 1, 1), (0, 1, 2), (0, 0, 2)] {
            assert!(matches!(
                run(seeks, limit, cap),
                Err(LeapfrogRefusal::GraphQueryBudgetExceeded {
                    metric: "output_tuples",
                    observed,
                    limit: actual,
                }) if actual == limit as u64 && observed == actual + 1
            ));
        }
    }

    #[test]
    fn triangle_4cycle_and_6way_graph007_deadlock_match_pairwise_oracle_bit_for_bit() {
        // 1) Cyclic triangle R(x,y) ⋈ S(y,z) ⋈ T(z,x) + starburst noise (AGM worst case!)
        let mut r_rows = Vec::new();
        let mut s_rows = Vec::new();
        let mut t_rows = Vec::new();
        // Plant 4 real triangles: (1,2,3), (1,2,6), (1,5,6), (4,5,6) plus 40 star spokes!
        for k in 100..140_u32 {
            r_rows.push(row(&[1, k], u64::from(k), 1));
            s_rows.push(row(&[k, 999], u64::from(k) + 1000, 1));
        }
        r_rows.extend([row(&[1, 2], 1, 2), row(&[4, 5], 2, 2), row(&[1, 5], 3, 3)]);
        s_rows.extend([row(&[2, 3], 4, 2), row(&[5, 6], 5, 4), row(&[2, 6], 6, 2)]);
        t_rows.extend([row(&[3, 1], 7, 5), row(&[6, 4], 8, 2), row(&[6, 1], 9, 2)]);

        let tri_q = ConjunctiveQuery {
            num_variables: 3,
            output_variables: vec![0, 1, 2],
            relations: vec![
                QueryRelation {
                    name: "R".into(),
                    var_columns: vec![0, 1],
                    rows: r_rows,
                },
                QueryRelation {
                    name: "S".into(),
                    var_columns: vec![1, 2],
                    rows: s_rows,
                },
                QueryRelation {
                    name: "T".into(),
                    var_columns: vec![2, 0],
                    rows: t_rows,
                },
            ],
        };
        let lf = execute_conjunctive_join(
            &tri_q,
            JoinEngineMode::Leapfrog,
            JoinBudgets::default(),
            &AllowAllPredicate,
            &AllowAllPredicate,
            &|| false,
        )
        .unwrap();
        let pw = execute_conjunctive_join(
            &tri_q,
            JoinEngineMode::PairwiseReference,
            JoinBudgets::default(),
            &AllowAllPredicate,
            &AllowAllPredicate,
            &|| false,
        )
        .unwrap();
        assert_eq!(lf.tuples, pw.tuples);
        let tri_keys: Vec<Vec<u32>> = lf.tuples.iter().map(|(k, _)| k.clone()).collect();
        assert_eq!(
            tri_keys,
            vec![vec![1, 2, 3], vec![1, 2, 6], vec![1, 5, 6], vec![4, 5, 6]]
        );
        // Check why-provenance epoch max: triangle (1,2,3) joins epochs (2, 2, 5) -> 5!
        assert_eq!(lf.tuples[0].1.effective_min_auth_epoch(), 5);
        assert_eq!(lf.tuples[0].1.distinct_witness_count(), 3);

        // 1b) 4-cycle diamond join: E1(a,b) ⋈ E2(b,c) ⋈ E3(c,d) ⋈ E4(d,a)
        let cycle4_q = ConjunctiveQuery {
            num_variables: 4,
            output_variables: vec![0, 1, 2, 3],
            relations: vec![
                QueryRelation {
                    name: "E1".into(),
                    var_columns: vec![0, 1],
                    rows: vec![
                        row(&[1, 10], 11, 1),
                        row(&[1, 20], 12, 2),
                        row(&[2, 30], 13, 1),
                    ],
                },
                QueryRelation {
                    name: "E2".into(),
                    var_columns: vec![1, 2],
                    rows: vec![row(&[10, 100], 21, 3), row(&[20, 100], 22, 1)],
                },
                QueryRelation {
                    name: "E3".into(),
                    var_columns: vec![2, 3],
                    rows: vec![row(&[100, 1000], 31, 4), row(&[100, 2000], 32, 2)],
                },
                QueryRelation {
                    name: "E4".into(),
                    var_columns: vec![3, 0],
                    rows: vec![row(&[1000, 1], 41, 2)],
                },
            ],
        };
        let lf4 = execute_conjunctive_join(
            &cycle4_q,
            JoinEngineMode::Leapfrog,
            JoinBudgets::default(),
            &AllowAllPredicate,
            &AllowAllPredicate,
            &|| false,
        )
        .unwrap();
        let pw4 = execute_conjunctive_join(
            &cycle4_q,
            JoinEngineMode::PairwiseReference,
            JoinBudgets::default(),
            &AllowAllPredicate,
            &AllowAllPredicate,
            &|| false,
        )
        .unwrap();
        assert_eq!(lf4.tuples, pw4.tuples);
        assert_eq!(lf4.tuples.len(), 2);
        assert_eq!(lf4.tuples[0].0, vec![1, 10, 100, 1000]);
        assert_eq!(lf4.tuples[1].0, vec![1, 20, 100, 1000]);

        // 2) 6-way cyclic GRAPH-007 coordination join:
        //    Principals(p) - Runs(r) - Leases(l) - Tasks(t) - Effects(e) - PRs(pr) - Principals(p)
        let g7_q = ConjunctiveQuery {
            num_variables: 6,
            output_variables: vec![0, 1, 2, 3, 4, 5],
            relations: vec![
                QueryRelation {
                    name: "PrincipalRuns".into(),
                    var_columns: vec![0, 1],
                    rows: vec![row(&[10, 100], 101, 2), row(&[20, 200], 102, 2)],
                },
                QueryRelation {
                    name: "RunLeases".into(),
                    var_columns: vec![1, 2],
                    rows: vec![row(&[100, 1000], 201, 2), row(&[200, 2000], 202, 2)],
                },
                QueryRelation {
                    name: "LeaseTasks".into(),
                    var_columns: vec![2, 3],
                    rows: vec![row(&[1000, 300], 301, 3), row(&[2000, 400], 302, 3)],
                },
                QueryRelation {
                    name: "TaskEffects".into(),
                    var_columns: vec![3, 4],
                    rows: vec![row(&[300, 500], 401, 2), row(&[400, 600], 402, 2)],
                },
                QueryRelation {
                    name: "EffectPrs".into(),
                    var_columns: vec![4, 5],
                    rows: vec![row(&[500, 700], 501, 4)],
                },
                QueryRelation {
                    name: "PrPrincipals".into(),
                    var_columns: vec![5, 0],
                    rows: vec![row(&[700, 10], 601, 2)],
                },
            ],
        };
        let lf6 = execute_conjunctive_join(
            &g7_q,
            JoinEngineMode::Leapfrog,
            JoinBudgets::default(),
            &AllowAllPredicate,
            &AllowAllPredicate,
            &|| false,
        )
        .unwrap();
        let pw6 = execute_conjunctive_join(
            &g7_q,
            JoinEngineMode::PairwiseReference,
            JoinBudgets::default(),
            &AllowAllPredicate,
            &AllowAllPredicate,
            &|| false,
        )
        .unwrap();
        assert_eq!(lf6.tuples, pw6.tuples);
        assert_eq!(lf6.tuples.len(), 1);
        assert_eq!(lf6.tuples[0].0, vec![10, 100, 1000, 300, 500, 700]);
        assert_eq!(lf6.tuples[0].1.distinct_witness_count(), 6);
        assert_eq!(lf6.tuples[0].1.effective_min_auth_epoch(), 4);
    }

    #[test]
    fn pre_traversal_auth_exclusion_leaves_zero_seek_and_witness_side_channel_and_budget_refuses() {
        let base_rows = vec![row(&[1, 2], 1, 2), row(&[2, 3], 2, 2), row(&[3, 1], 3, 2)];
        let secret_rows = vec![
            row(&[1, 2], 1, 2),
            row(&[2, 3], 2, 2),
            row(&[3, 1], 3, 2),
            // Unauthorized entities 901, 902, 903 forming a hidden triangle!
            row(&[901, 902], 91, 2),
            row(&[902, 903], 92, 2),
            row(&[903, 901], 93, 2),
        ];
        let allowed = EntityAllowlistPredicate::new(BTreeSet::from([1, 2, 3]), 2);
        let q_clean = ConjunctiveQuery {
            num_variables: 3,
            output_variables: vec![0, 1, 2],
            relations: vec![
                QueryRelation {
                    name: "E1".into(),
                    var_columns: vec![0, 1],
                    rows: base_rows.clone(),
                },
                QueryRelation {
                    name: "E2".into(),
                    var_columns: vec![1, 2],
                    rows: base_rows.clone(),
                },
                QueryRelation {
                    name: "E3".into(),
                    var_columns: vec![2, 0],
                    rows: base_rows,
                },
            ],
        };
        let q_with_secret = ConjunctiveQuery {
            num_variables: 3,
            output_variables: vec![0, 1, 2],
            relations: vec![
                QueryRelation {
                    name: "E1".into(),
                    var_columns: vec![0, 1],
                    rows: secret_rows.clone(),
                },
                QueryRelation {
                    name: "E2".into(),
                    var_columns: vec![1, 2],
                    rows: secret_rows.clone(),
                },
                QueryRelation {
                    name: "E3".into(),
                    var_columns: vec![2, 0],
                    rows: secret_rows,
                },
            ],
        };
        let r_clean = execute_conjunctive_join(
            &q_clean,
            JoinEngineMode::Leapfrog,
            JoinBudgets::default(),
            &allowed,
            &AllowAllPredicate,
            &|| false,
        )
        .unwrap();
        let r_secret = execute_conjunctive_join(
            &q_with_secret,
            JoinEngineMode::Leapfrog,
            JoinBudgets::default(),
            &allowed,
            &AllowAllPredicate,
            &|| false,
        )
        .unwrap();
        // EXACT seek count AND output parity: unauthorized rows never entered any trie!
        assert_eq!(r_clean.tuples, r_secret.tuples);
        assert_eq!(r_clean.telemetry.seeks, r_secret.telemetry.seeks);

        // Strict budget refusal when max_seeks = 1!
        let tiny_budget = JoinBudgets {
            max_seeks: 1,
            allow_bounded_fallback: false,
            ..JoinBudgets::default()
        };
        assert!(matches!(
            execute_conjunctive_join(
                &q_clean,
                JoinEngineMode::Leapfrog,
                tiny_budget,
                &AllowAllPredicate,
                &AllowAllPredicate,
                &|| false,
            ),
            Err(LeapfrogRefusal::GraphQueryBudgetExceeded {
                metric: "seeks",
                ..
            })
        ));
    }
}
