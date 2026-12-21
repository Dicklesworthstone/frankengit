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

    const fn estimated_bytes() -> usize {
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
/// so one tenant's traffic can never evict entries inside another live tenant's
/// partition. Globally, total memory and partition count are bounded by
/// `max_partitions` and `max_total_bytes`: when a global cap would be exceeded,
/// whole least-recently-used partitions are evicted deterministically and empty
/// partitions are never retained. Never stores partial, cancelled, or failed
/// frames.
#[derive(Clone, Debug)]
pub struct TenantScopedRefinementCache {
    max_entries_per_partition: usize,
    max_bytes_per_partition: usize,
    max_partitions: usize,
    max_total_bytes: usize,
    partitions: BTreeMap<(TenantId, RepositoryId), TenantCachePartition>,
    partition_lru: VecDeque<(TenantId, RepositoryId)>,
    total_bytes: usize,
    retired_hits: u64,
    retired_misses: u64,
    retired_evictions: u64,
    evicted_partitions: u64,
    misses_without_partition: u64,
}

impl TenantScopedRefinementCache {
    /// Default global partition cap applied by [`Self::new`] so total cache
    /// memory stays strictly bounded even across unbounded tenant/repository
    /// churn.
    pub const DEFAULT_MAX_PARTITIONS: usize = 256;

    /// Creates a bounded per-(tenant, repository) partitioned cache with the
    /// default global partition cap ([`Self::DEFAULT_MAX_PARTITIONS`]) and
    /// matching global byte bound (`max_bytes_per_partition * DEFAULT_MAX_PARTITIONS`).
    /// Zero capacity creates a no-op cache that never stores entries.
    #[must_use]
    pub const fn new(max_entries_per_partition: usize, max_bytes_per_partition: usize) -> Self {
        Self::with_global_limits(
            max_entries_per_partition,
            max_bytes_per_partition,
            Self::DEFAULT_MAX_PARTITIONS,
            max_bytes_per_partition.saturating_mul(Self::DEFAULT_MAX_PARTITIONS),
        )
    }

    /// Creates a bounded per-(tenant, repository) partitioned cache with
    /// explicit per-partition and global caps (`max_partitions` and
    /// `max_total_bytes`). Zero on any cap creates a no-op cache that never
    /// stores entries or retains partitions.
    #[must_use]
    pub const fn with_global_limits(
        max_entries_per_partition: usize,
        max_bytes_per_partition: usize,
        max_partitions: usize,
        max_total_bytes: usize,
    ) -> Self {
        Self {
            max_entries_per_partition,
            max_bytes_per_partition,
            max_partitions,
            max_total_bytes,
            partitions: BTreeMap::new(),
            partition_lru: VecDeque::new(),
            total_bytes: 0,
            retired_hits: 0,
            retired_misses: 0,
            retired_evictions: 0,
            evicted_partitions: 0,
            misses_without_partition: 0,
        }
    }

    const fn partition_id(key: &RefinementCacheKey) -> (TenantId, RepositoryId) {
        (key.scope.tenant_id, key.scope.repository_id)
    }

    fn touch_partition(&mut self, pid: (TenantId, RepositoryId)) {
        if self.partition_lru.back() != Some(&pid) {
            self.partition_lru.retain(|existing| existing != &pid);
            self.partition_lru.push_back(pid);
        }
    }

    fn remove_partition(
        &mut self,
        pid: (TenantId, RepositoryId),
        count_entries_as_evicted: bool,
    ) -> bool {
        let Some(removed) = self.partitions.remove(&pid) else {
            return false;
        };
        self.partition_lru.retain(|existing| existing != &pid);
        self.total_bytes = self.total_bytes.saturating_sub(removed.used_bytes);
        self.retired_hits = self.retired_hits.saturating_add(removed.hits);
        self.retired_misses = self.retired_misses.saturating_add(removed.misses);
        let entry_evictions = if count_entries_as_evicted {
            u64::try_from(removed.entries.len()).unwrap_or(u64::MAX)
        } else {
            0
        };
        self.retired_evictions = self
            .retired_evictions
            .saturating_add(removed.evictions)
            .saturating_add(entry_evictions);
        if count_entries_as_evicted {
            self.evicted_partitions = self.evicted_partitions.saturating_add(1);
        }
        true
    }

    fn evict_lru_partition_excluding(&mut self, exclude: Option<(TenantId, RepositoryId)>) -> bool {
        let victim = self
            .partition_lru
            .iter()
            .copied()
            .find(|pid| exclude != Some(*pid));
        let Some(victim) = victim else {
            return false;
        };
        self.remove_partition(victim, true)
    }

    /// Looks up a previously completed [`RefinedFrame`] strictly inside the
    /// caller's `(tenant_id, repository_id)` partition under `key`.
    /// Cross-tenant, cross-principal, cross-scope, cross-authorizer-view, or
    /// cross-generation keys always miss. Cache hits refresh partition recency
    /// for deterministic whole-partition LRU eviction.
    pub fn get(&mut self, key: &RefinementCacheKey) -> Option<RefinedFrame> {
        let Ok(frame) = self.get_checked(key, || Ok::<(), std::convert::Infallible>(()));
        frame
    }

    /// Check delivery only on a hit, before cloning the frame, counting the hit
    /// or refreshing the partition's recency. Misses still take the cold path.
    pub(super) fn get_checked<E>(
        &mut self,
        key: &RefinementCacheKey,
        before_hit: impl FnOnce() -> Result<(), E>,
    ) -> Result<Option<RefinedFrame>, E> {
        let pid = Self::partition_id(key);
        let hit = {
            let Some(partition) = self.partitions.get_mut(&pid) else {
                self.misses_without_partition = self.misses_without_partition.saturating_add(1);
                return Ok(None);
            };
            if let Some((frame, _)) = partition.entries.get(key) {
                before_hit()?;
                partition.hits = partition.hits.saturating_add(1);
                let mut cloned = frame.clone();
                cloned.receipt.served_from_cache = true;
                Some(cloned)
            } else {
                partition.misses = partition.misses.saturating_add(1);
                None
            }
        };
        if hit.is_some() {
            self.touch_partition(pid);
        }
        Ok(hit)
    }

    /// Inserts a completed [`RefinedFrame`] strictly into its own
    /// `(tenant_id, repository_id)` partition if it fits within configured
    /// per-partition and global limits, deterministically evicting oldest
    /// entries inside `pid` for per-partition bounds and whole LRU partitions
    /// for global `max_partitions` / `max_total_bytes` bounds. Empty partitions
    /// are never retained.
    pub fn insert(&mut self, key: RefinementCacheKey, mut frame: RefinedFrame) {
        if self.max_entries_per_partition == 0
            || self.max_bytes_per_partition == 0
            || self.max_partitions == 0
            || self.max_total_bytes == 0
        {
            return;
        }
        frame.receipt.served_from_cache = false;
        let entry_bytes = RefinementCacheKey::estimated_bytes()
            .saturating_add(estimate_refined_frame_bytes(&frame));
        if entry_bytes > self.max_bytes_per_partition || entry_bytes > self.max_total_bytes {
            return;
        }
        let pid = Self::partition_id(&key);

        if self.partitions.contains_key(&pid) {
            let mut freed_bytes = 0usize;
            if let Some(partition) = self.partitions.get_mut(&pid) {
                if let Some((_, old_bytes)) = partition.entries.remove(&key) {
                    partition.used_bytes = partition.used_bytes.saturating_sub(old_bytes);
                    freed_bytes = freed_bytes.saturating_add(old_bytes);
                    partition.order.retain(|existing| existing != &key);
                }
                while partition.entries.len() >= self.max_entries_per_partition
                    || partition.used_bytes.saturating_add(entry_bytes)
                        > self.max_bytes_per_partition
                {
                    let Some(oldest) = partition.order.pop_front() else {
                        break;
                    };
                    if let Some((_, removed_bytes)) = partition.entries.remove(&oldest) {
                        partition.used_bytes = partition.used_bytes.saturating_sub(removed_bytes);
                        freed_bytes = freed_bytes.saturating_add(removed_bytes);
                        partition.evictions = partition.evictions.saturating_add(1);
                    }
                }
            }
            self.total_bytes = self.total_bytes.saturating_sub(freed_bytes);

            while self.total_bytes.saturating_add(entry_bytes) > self.max_total_bytes {
                if self.evict_lru_partition_excluding(Some(pid)) {
                    continue;
                }
                let mut local_freed = 0usize;
                let popped = if let Some(partition) = self.partitions.get_mut(&pid) {
                    if let Some(oldest) = partition.order.pop_front() {
                        if let Some((_, removed_bytes)) = partition.entries.remove(&oldest) {
                            partition.used_bytes =
                                partition.used_bytes.saturating_sub(removed_bytes);
                            local_freed = removed_bytes;
                            partition.evictions = partition.evictions.saturating_add(1);
                        }
                        true
                    } else {
                        false
                    }
                } else {
                    false
                };
                self.total_bytes = self.total_bytes.saturating_sub(local_freed);
                if !popped {
                    break;
                }
            }

            let inserted = if let Some(partition) = self.partitions.get_mut(&pid)
                && partition.entries.len() < self.max_entries_per_partition
                && partition.used_bytes.saturating_add(entry_bytes) <= self.max_bytes_per_partition
                && self.total_bytes.saturating_add(entry_bytes) <= self.max_total_bytes
            {
                partition.used_bytes = partition.used_bytes.saturating_add(entry_bytes);
                partition.order.push_back(key.clone());
                partition.entries.insert(key, (frame, entry_bytes));
                self.total_bytes = self.total_bytes.saturating_add(entry_bytes);
                true
            } else {
                false
            };
            if inserted {
                self.touch_partition(pid);
            } else if self
                .partitions
                .get(&pid)
                .is_some_and(|partition| partition.entries.is_empty())
            {
                self.remove_partition(pid, false);
            }
            return;
        }

        while self.partitions.len() >= self.max_partitions {
            if !self.evict_lru_partition_excluding(None) {
                break;
            }
        }
        while self.total_bytes.saturating_add(entry_bytes) > self.max_total_bytes {
            if !self.evict_lru_partition_excluding(None) {
                break;
            }
        }
        if self.partitions.len() < self.max_partitions
            && self.total_bytes.saturating_add(entry_bytes) <= self.max_total_bytes
        {
            let mut partition = TenantCachePartition {
                used_bytes: entry_bytes,
                ..TenantCachePartition::default()
            };
            partition.order.push_back(key.clone());
            partition.entries.insert(key, (frame, entry_bytes));
            self.partitions.insert(pid, partition);
            self.partition_lru.push_back(pid);
            self.total_bytes = self.total_bytes.saturating_add(entry_bytes);
        }
    }

    /// Number of currently live non-empty `(tenant_id, repository_id)` partitions.
    #[must_use]
    pub fn partition_count(&self) -> usize {
        self.partitions.len()
    }

    /// Configured global ceiling on live partitions.
    #[must_use]
    pub const fn max_partitions(&self) -> usize {
        self.max_partitions
    }

    /// Configured global ceiling on total cached bytes across all partitions.
    #[must_use]
    pub const fn max_total_bytes(&self) -> usize {
        self.max_total_bytes
    }

    /// Number of whole partitions evicted to enforce global caps.
    #[must_use]
    pub const fn evicted_partitions(&self) -> u64 {
        self.evicted_partitions
    }

    /// Drops an entire `(tenant_id, repository_id)` partition if present,
    /// releasing its memory immediately without leaving an empty partition.
    pub fn clear_partition(&mut self, tenant_id: TenantId, repository_id: RepositoryId) -> bool {
        self.remove_partition((tenant_id, repository_id), false)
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
            hits: self.retired_hits,
            misses: self
                .retired_misses
                .saturating_add(self.misses_without_partition),
            evictions: self.retired_evictions,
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
