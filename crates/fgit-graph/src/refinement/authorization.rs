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
use fgit_types::{Digest, GitOid, RepositoryId, TenantId};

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

#[derive(Clone, Debug, Default)]
struct TenantCachePartition {
    entries: BTreeMap<RefinementCacheKey, (RefinedFrame, usize)>,
    order: VecDeque<RefinementCacheKey>,
    used_bytes: usize,
    hits: u64,
    misses: u64,
    evictions: u64,
}

impl TenantCachePartition {
    fn stats(&self) -> CacheStats {
        CacheStats {
            entries: self.entries.len(),
            bytes: self.used_bytes,
            hits: self.hits,
            misses: self.misses,
            evictions: self.evictions,
        }
    }
}

/// Bounded, deterministic, strictly tenant- and repository-partitioned cache
/// for completed [`RefinedFrame`]s.
///
/// Each `(TenantId, RepositoryId)` owns its own isolated `BTreeMap` + FIFO
/// `VecDeque` capped by `max_entries_per_partition` and `max_bytes_per_partition`
/// so one tenant's traffic can never evict another tenant's entries or observe
/// cross-tenant eviction side-channels. Never stores partial, cancelled, or
/// failed frames.
#[derive(Clone, Debug)]
pub struct TenantScopedRefinementCache {
    max_entries_per_partition: usize,
    max_bytes_per_partition: usize,
    partitions: BTreeMap<(TenantId, RepositoryId), TenantCachePartition>,
    misses_without_partition: u64,
}

impl TenantScopedRefinementCache {
    /// Creates a bounded per-(tenant, repository) partitioned cache. Zero
    /// capacity creates a no-op cache that never stores entries.
    #[must_use]
    pub const fn new(max_entries_per_partition: usize, max_bytes_per_partition: usize) -> Self {
        Self {
            max_entries_per_partition,
            max_bytes_per_partition,
            partitions: BTreeMap::new(),
            misses_without_partition: 0,
        }
    }

    fn partition_id(key: &RefinementCacheKey) -> (TenantId, RepositoryId) {
        (key.scope.tenant_id, key.scope.repository_id)
    }

    /// Looks up a previously completed [`RefinedFrame`] strictly inside the
    /// caller's `(tenant_id, repository_id)` partition under `key`.
    /// Cross-tenant, cross-principal, cross-scope, cross-authorizer-view, or
    /// cross-generation keys always miss.
    pub fn get(&mut self, key: &RefinementCacheKey) -> Option<RefinedFrame> {
        let pid = Self::partition_id(key);
        let Some(partition) = self.partitions.get_mut(&pid) else {
            self.misses_without_partition = self.misses_without_partition.saturating_add(1);
            return None;
        };
        if let Some((frame, _)) = partition.entries.get(key) {
            partition.hits = partition.hits.saturating_add(1);
            let mut cloned = frame.clone();
            cloned.receipt.served_from_cache = true;
            Some(cloned)
        } else {
            partition.misses = partition.misses.saturating_add(1);
            None
        }
    }

    /// Inserts a completed [`RefinedFrame`] strictly into its own
    /// `(tenant_id, repository_id)` partition if it fits within configured
    /// per-partition entry and byte limits, deterministically evicting oldest
    /// entries within that partition only.
    pub fn insert(&mut self, key: RefinementCacheKey, mut frame: RefinedFrame) {
        if self.max_entries_per_partition == 0 || self.max_bytes_per_partition == 0 {
            return;
        }
        frame.receipt.served_from_cache = false;
        let entry_bytes = key
            .estimated_bytes()
            .saturating_add(estimate_refined_frame_bytes(&frame));
        if entry_bytes > self.max_bytes_per_partition {
            return;
        }
        let pid = Self::partition_id(&key);
        let partition = self.partitions.entry(pid).or_default();
        if let Some((_, old_bytes)) = partition.entries.remove(&key) {
            partition.used_bytes = partition.used_bytes.saturating_sub(old_bytes);
            partition.order.retain(|existing| existing != &key);
        }
        while partition.entries.len() >= self.max_entries_per_partition
            || partition.used_bytes.saturating_add(entry_bytes) > self.max_bytes_per_partition
        {
            let Some(oldest) = partition.order.pop_front() else {
                break;
            };
            if let Some((_, removed_bytes)) = partition.entries.remove(&oldest) {
                partition.used_bytes = partition.used_bytes.saturating_sub(removed_bytes);
                partition.evictions = partition.evictions.saturating_add(1);
            }
        }
        if partition.entries.len() < self.max_entries_per_partition
            && partition.used_bytes.saturating_add(entry_bytes) <= self.max_bytes_per_partition
        {
            partition.used_bytes = partition.used_bytes.saturating_add(entry_bytes);
            partition.order.push_back(key.clone());
            partition.entries.insert(key, (frame, entry_bytes));
        }
    }

    /// Per-(tenant, repository) occupancy and hit/miss/eviction counters.
    #[must_use]
    pub fn partition_stats(&self, tenant_id: TenantId, repository_id: RepositoryId) -> CacheStats {
        self.partitions
            .get(&(tenant_id, repository_id))
            .map_or_else(CacheStats::default, TenantCachePartition::stats)
    }

    /// Aggregate occupancy and hit/miss/eviction counters across all partitions.
    #[must_use]
    pub fn stats(&self) -> CacheStats {
        let mut total = CacheStats {
            misses: self.misses_without_partition,
            ..CacheStats::default()
        };
        for partition in self.partitions.values() {
            total.entries = total.entries.saturating_add(partition.entries.len());
            total.bytes = total.bytes.saturating_add(partition.used_bytes);
            total.hits = total.hits.saturating_add(partition.hits);
            total.misses = total.misses.saturating_add(partition.misses);
            total.evictions = total.evictions.saturating_add(partition.evictions);
        }
        total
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
