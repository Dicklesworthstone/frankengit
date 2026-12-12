//! Authorization-before-disclosure filters and tenant-scoped refinement caches.
//!
//! `AGENTS.md` §8 requires authorization to precede disclosure of candidate
//! text, embeddings, graph neighbors, scores, or aggregate counts. Caching
//! partitions strictly on `(tenant, repository, principal, scope_digest,
//! query_digest, generation_vector_digest, profile_digest, budget_digest)` so
//! neither hit/miss timing nor cached scores can leak across tenants,
//! principals, visibility rules, or generations.

use std::collections::{BTreeMap, VecDeque};

use fgit_codec::CodecRefusal;
use fgit_types::{Digest, GitOid};

use crate::algorithms::GraphNodeId;

use super::{RefinedFrame, RefinementIdentity, TenantAuthorizationScope};

/// Mandatory authorization predicate consulted BEFORE disclosure of candidate
/// text, semantic features, graph neighbors, scores, or aggregate counts.
pub trait CandidateAuthorizer {
    /// Returns `true` iff `scope` is authorized to observe the candidate
    /// `(candidate_id, blob_id)`.
    fn authorizes_candidate(
        &self,
        scope: &TenantAuthorizationScope,
        candidate_id: &[u8],
        blob_id: GitOid,
    ) -> bool;

    /// Returns `true` iff `scope` is authorized to observe `node` in the pinned
    /// FG-031 graph view. Unauthorized nodes and all incident edges are removed
    /// BEFORE graph traversal so they cannot perturb PPR mass or neighbor counts.
    fn authorizes_graph_node(&self, scope: &TenantAuthorizationScope, node: GraphNodeId) -> bool;
}

/// Whole-repository read authorizer for callers that have already verified
/// whole-repository visibility at the enclosing node boundary (e.g., an
/// authenticated `SourceReadContext` with no per-path hidden filter).
#[derive(Clone, Copy, Debug, Default)]
pub struct AllowAllAuthorizer;

impl CandidateAuthorizer for AllowAllAuthorizer {
    fn authorizes_candidate(
        &self,
        _scope: &TenantAuthorizationScope,
        _candidate_id: &[u8],
        _blob_id: GitOid,
    ) -> bool {
        true
    }

    fn authorizes_graph_node(&self, _scope: &TenantAuthorizationScope, _node: GraphNodeId) -> bool {
        true
    }
}

/// Strictly tenant-, repository-, principal-, scope-, generation-, query-,
/// profile-, budget-, initial-frame-, and channel-configuration-scoped cache key.
#[derive(Clone, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub struct RefinementCacheKey {
    pub scope: TenantAuthorizationScope,
    pub query_digest: Digest,
    pub generation_vector_digest: Digest,
    pub profile_digest: Digest,
    pub budget_digest: Digest,
    pub initial_frame_digest: Digest,
    pub channels_config_digest: Digest,
}

impl RefinementCacheKey {
    /// Derives the complete cache key from an authenticated `RefinementIdentity`,
    /// its immutable `InitialFrame` digest, and the canonical digest of the
    /// channel/option/annotation configuration.
    pub fn from_identity(
        identity: &RefinementIdentity,
        initial_frame_digest: Digest,
        channels_config_digest: Digest,
    ) -> Result<Self, CodecRefusal> {
        Ok(Self {
            scope: identity.capability_scope.clone(),
            query_digest: identity.query_digest,
            generation_vector_digest: identity.generation_vector.digest()?,
            profile_digest: identity.profile.digest()?,
            budget_digest: identity.budget.digest()?,
            initial_frame_digest,
            channels_config_digest,
        })
    }

    fn estimated_bytes(&self) -> usize {
        // Fixed-size identity digests + tenant/repo/principal bytes.
        320
    }
}

/// Observable cache accounting for deterministic tests and telemetry.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct CacheStats {
    pub entries: usize,
    pub bytes: usize,
    pub hits: u64,
    pub misses: u64,
    pub evictions: u64,
}

/// Bounded, deterministic, strictly tenant- and principal-scoped cache for
/// completed [`RefinedFrame`]s.
///
/// Uses `BTreeMap` + FIFO `VecDeque` so eviction order never depends on
/// randomized hashing. Never stores partial, cancelled, or failed frames.
#[derive(Clone, Debug)]
pub struct TenantScopedRefinementCache {
    max_entries: usize,
    max_bytes: usize,
    entries: BTreeMap<RefinementCacheKey, (RefinedFrame, usize)>,
    order: VecDeque<RefinementCacheKey>,
    used_bytes: usize,
    hits: u64,
    misses: u64,
    evictions: u64,
}

impl TenantScopedRefinementCache {
    /// Creates a bounded cache. Zero capacity creates a no-op cache that never
    /// stores entries.
    #[must_use]
    pub const fn new(max_entries: usize, max_bytes: usize) -> Self {
        Self {
            max_entries,
            max_bytes,
            entries: BTreeMap::new(),
            order: VecDeque::new(),
            used_bytes: 0,
            hits: 0,
            misses: 0,
            evictions: 0,
        }
    }

    /// Looks up a previously completed [`RefinedFrame`] strictly under `key`.
    /// Cross-tenant, cross-principal, cross-scope, or cross-generation keys
    /// always miss.
    pub fn get(&mut self, key: &RefinementCacheKey) -> Option<RefinedFrame> {
        if let Some((frame, _)) = self.entries.get(key) {
            self.hits = self.hits.saturating_add(1);
            let mut cloned = frame.clone();
            cloned.receipt.served_from_cache = true;
            Some(cloned)
        } else {
            self.misses = self.misses.saturating_add(1);
            None
        }
    }

    /// Inserts a completed [`RefinedFrame`] if it fits within configured entry
    /// and byte limits, deterministically evicting oldest entries first.
    pub fn insert(&mut self, key: RefinementCacheKey, mut frame: RefinedFrame) {
        if self.max_entries == 0 || self.max_bytes == 0 {
            return;
        }
        frame.receipt.served_from_cache = false;
        let entry_bytes = key
            .estimated_bytes()
            .saturating_add(estimate_refined_frame_bytes(&frame));
        if entry_bytes > self.max_bytes {
            return;
        }
        if let Some((_, old_bytes)) = self.entries.remove(&key) {
            self.used_bytes = self.used_bytes.saturating_sub(old_bytes);
            self.order.retain(|existing| existing != &key);
        }
        while self.entries.len() >= self.max_entries
            || self.used_bytes.saturating_add(entry_bytes) > self.max_bytes
        {
            let Some(oldest) = self.order.pop_front() else {
                break;
            };
            if let Some((_, removed_bytes)) = self.entries.remove(&oldest) {
                self.used_bytes = self.used_bytes.saturating_sub(removed_bytes);
                self.evictions = self.evictions.saturating_add(1);
            }
        }
        if self.entries.len() < self.max_entries
            && self.used_bytes.saturating_add(entry_bytes) <= self.max_bytes
        {
            self.used_bytes = self.used_bytes.saturating_add(entry_bytes);
            self.order.push_back(key.clone());
            self.entries.insert(key, (frame, entry_bytes));
        }
    }

    /// Current cache occupancy and hit/miss/eviction counters.
    #[must_use]
    pub fn stats(&self) -> CacheStats {
        CacheStats {
            entries: self.entries.len(),
            bytes: self.used_bytes,
            hits: self.hits,
            misses: self.misses,
            evictions: self.evictions,
        }
    }
}

pub(crate) fn estimate_refined_frame_bytes(frame: &RefinedFrame) -> usize {
    let mut total = 512usize;
    for candidate in &frame.candidates {
        total = total
            .saturating_add(candidate.candidate_id.len())
            .saturating_add(192);
    }
    if frame.graph_witness.is_some() {
        total = total.saturating_add(256);
    }
    if let Some(evidence) = &frame.statistical_evidence {
        total = total
            .saturating_add(256)
            .saturating_add(evidence.assumptions.len().saturating_mul(64));
    }
    total
}
