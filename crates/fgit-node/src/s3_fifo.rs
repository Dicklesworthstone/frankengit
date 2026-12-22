//! Pure-Rust `#![forbid(unsafe_code)]` S3-FIFO cache eviction with compiled
//! asymmetric cache-admission loss matrix (`A11`), compact 32-byte key-only
//! ghost ring, oversize-item bypass, strict domain-tagged keys, and
//! power-of-2 sharded concurrency (`frankengit-b74j`, Yang et al. SOSP 2023).
//!
//! Strictly `L4` (in `fgit-node`): zero floats, zero external crates, zero
//! `.await` while holding any shard lock. Behavioral transparency invariant
//! (`AGENTS.md` §7): replacement policy affects only derived-cache hit rate
//! and latency, never canonical Git bytes, ordering, tie-breaks, or caller
//! authorization. Instant rollback via [`EvictionPolicy::LruBaseline`].

use std::collections::{BTreeMap, HashMap, VecDeque};
use std::hash::Hash;
use std::sync::Mutex;
use std::sync::atomic::{AtomicUsize, Ordering};

use fgit_crypto::{DigestHasher, Sha256Hasher};
use fgit_types::{GitHashAlgorithm, RepositoryId, TenantId};

/// Default shard count for [`ShardedS3FifoCache`] (power of two).
pub const DEFAULT_S3_FIFO_SHARDS: usize = 16;
/// Default small-queue share in permille (`100` = 10%).
pub const DEFAULT_SMALL_RATIO_PERMILLE: u16 = 100;
/// Lower bound for adaptive small-queue share in permille (`50` = 5%).
pub const MIN_SMALL_RATIO_PERMILLE: u16 = 50;
/// Upper bound for adaptive small-queue share in permille (`250` = 25%).
pub const MAX_SMALL_RATIO_PERMILLE: u16 = 250;
/// Maximum saturated 2-bit frequency counter value per resident entry.
pub const MAX_ENTRY_FREQ: u8 = 3;
/// Default eviction hysteresis window before adjusting `small_ratio_permille`.
pub const DEFAULT_HYSTERESIS_WINDOW: u64 = 64;
/// Fixed-point denominator for posterior probabilities (`1_000_000` = 100%).
pub const PPM_SCALE: u64 = 1_000_000;

const DOMAIN_KEY_PREFIX: &[u8] = b"frankengit/s3-fifo-domain-key/v1\0";

/// Selectable cache replacement policy with instant rollback to exact LRU.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub enum EvictionPolicy {
    /// S3-FIFO with bounded ghost-posterior adaptive split and compiled `A11`
    /// asymmetric admission loss matrix (production default).
    #[default]
    S3FifoAdaptive,
    /// S3-FIFO with fixed `small_ratio_permille` (default 10% / 90%).
    S3FifoStatic,
    /// Exact deterministic LRU baseline comparator & instant rollback mode.
    LruBaseline,
}

impl EvictionPolicy {
    /// Canonical lowercase label for CLI, metrics, and NDJSON telemetry.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::S3FifoAdaptive => "s3-fifo-adaptive",
            Self::S3FifoStatic => "s3-fifo-static",
            Self::LruBaseline => "lru-baseline",
        }
    }

    /// Parses canonical policy labels (`s3-fifo-adaptive`, `s3-fifo-static`, `lru-baseline`).
    pub fn parse(raw: &str) -> Result<Self, &'static str> {
        match raw {
            "s3-fifo-adaptive" => Ok(Self::S3FifoAdaptive),
            "s3-fifo-static" => Ok(Self::S3FifoStatic),
            "lru-baseline" => Ok(Self::LruBaseline),
            _ => Err("eviction policy must be s3-fifo-adaptive, s3-fifo-static, or lru-baseline"),
        }
    }
}

/// Namespace discriminator inside [`CacheDomainKey`] so distinct derived cache
/// families can never alias even over identical raw key bytes.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
#[repr(u8)]
pub enum CacheKeyKind {
    ObjectDecode = 1,
    PackComputation = 2,
    ReceivedPack = 3,
    RepoHandle = 4,
    Generic = 5,
}

/// Canonical byte encoding trait for raw cache keys used in domain-separated
/// SHA-256 digests (`Ghost` ring entries and shard routing).
pub trait CacheKeyBytes {
    /// Appends canonical domain-unique key bytes to `hasher`.
    fn hash_key_bytes(&self, hasher: &mut Sha256Hasher);
}

impl CacheKeyBytes for fgit_types::GitOid {
    fn hash_key_bytes(&self, hasher: &mut Sha256Hasher) {
        let alg_tag: u8 = match self.algorithm() {
            GitHashAlgorithm::Sha1 => 1,
            GitHashAlgorithm::Sha256 => 2,
        };
        hasher.update(&[alg_tag]);
        hasher.update(self.as_bytes());
    }
}

impl CacheKeyBytes for [u8; 32] {
    fn hash_key_bytes(&self, hasher: &mut Sha256Hasher) {
        hasher.update(self);
    }
}

impl CacheKeyBytes for Vec<u8> {
    fn hash_key_bytes(&self, hasher: &mut Sha256Hasher) {
        hasher.update(&(self.len() as u64).to_be_bytes());
        hasher.update(self);
    }
}

impl CacheKeyBytes for String {
    fn hash_key_bytes(&self, hasher: &mut Sha256Hasher) {
        hasher.update(&(self.len() as u64).to_be_bytes());
        hasher.update(self.as_bytes());
    }
}

impl CacheKeyBytes for u64 {
    fn hash_key_bytes(&self, hasher: &mut Sha256Hasher) {
        hasher.update(&self.to_be_bytes());
    }
}

/// Strict multi-tenant, repository, hash-algorithm, and key-kind tagged cache
/// key ensuring zero cross-tenant or SHA-1/SHA-256 aliasing.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct CacheDomainKey<K> {
    pub tenant_id: TenantId,
    pub repository_id: RepositoryId,
    pub hash_algorithm: GitHashAlgorithm,
    pub key_kind: CacheKeyKind,
    pub raw_key: K,
}

impl<K> CacheDomainKey<K> {
    /// Constructs a strictly domain-tagged cache key.
    #[must_use]
    pub const fn new(
        tenant_id: TenantId,
        repository_id: RepositoryId,
        hash_algorithm: GitHashAlgorithm,
        key_kind: CacheKeyKind,
        raw_key: K,
    ) -> Self {
        Self {
            tenant_id,
            repository_id,
            hash_algorithm,
            key_kind,
            raw_key,
        }
    }

    /// Computes the canonical 32-byte domain-separated SHA-256 digest used for
    /// shard routing and compact key-only `Ghost` ring membership.
    #[must_use]
    pub fn digest(&self) -> [u8; 32]
    where
        K: CacheKeyBytes,
    {
        let mut hasher = Sha256Hasher::new();
        hasher.update(DOMAIN_KEY_PREFIX);
        hasher.update(self.tenant_id.as_bytes());
        hasher.update(self.repository_id.as_bytes());
        hasher.update(&[match self.hash_algorithm {
            GitHashAlgorithm::Sha1 => 1,
            GitHashAlgorithm::Sha256 => 2,
        }]);
        hasher.update(&[self.key_kind as u8]);
        self.raw_key.hash_key_bytes(&mut hasher);
        hasher.finish()
    }
}

/// Action selected by the compiled `A11` asymmetric cache-admission loss matrix.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum AdmissionAction {
    /// Admit directly to `Main` (ghost hit or high-reuse posterior).
    AdmitMain,
    /// Admit to probation `Small` queue (medium/uncertain posterior).
    AdmitSmall,
    /// Bypass/reject caching (oversize one-hit-wonder under scan regime).
    Reject,
}

impl AdmissionAction {
    /// Canonical lowercase label for telemetry cards.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::AdmitMain => "admit_main",
            Self::AdmitSmall => "admit_small",
            Self::Reject => "reject",
        }
    }
}

/// Compiled `A11` asymmetric cache-admission loss matrix (`DECISION-TEMPLATES.md`).
///
/// States: `[HighReuse, MediumReuse, OneHitWonder]`:
/// - `L(AdmitMain,  {high, med, one_hit}) = [1, 4, 18]`
/// - `L(AdmitSmall, {high, med, one_hit}) = [3, 2, 7]`
/// - `L(Reject,     {high, med, one_hit}) = [30, 8, 1]`
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct A11LossMatrix {
    pub admit_main: [u64; 3],
    pub admit_small: [u64; 3],
    pub reject: [u64; 3],
}

impl Default for A11LossMatrix {
    fn default() -> Self {
        Self {
            admit_main: [1, 4, 18],
            admit_small: [3, 2, 7],
            reject: [30, 8, 1],
        }
    }
}

impl A11LossMatrix {
    /// Evaluates expected losses (in integer fixed-point units) for a posterior
    /// `(p_high_ppm, p_med_ppm, p_one_hit_ppm)` summing to `PPM_SCALE` and
    /// selects the minimizing action with closed deterministic tie-break
    /// `AdmitMain < AdmitSmall < Reject`.
    #[must_use]
    pub const fn evaluate(
        &self,
        p_high_ppm: u64,
        p_med_ppm: u64,
        p_one_hit_ppm: u64,
        allow_small: bool,
    ) -> (AdmissionAction, u128, u128, u128) {
        let loss_main = (p_high_ppm as u128) * (self.admit_main[0] as u128)
            + (p_med_ppm as u128) * (self.admit_main[1] as u128)
            + (p_one_hit_ppm as u128) * (self.admit_main[2] as u128);
        let loss_small = (p_high_ppm as u128) * (self.admit_small[0] as u128)
            + (p_med_ppm as u128) * (self.admit_small[1] as u128)
            + (p_one_hit_ppm as u128) * (self.admit_small[2] as u128);
        let loss_reject = (p_high_ppm as u128) * (self.reject[0] as u128)
            + (p_med_ppm as u128) * (self.reject[1] as u128)
            + (p_one_hit_ppm as u128) * (self.reject[2] as u128);

        let chosen = if allow_small {
            if loss_main <= loss_small && loss_main <= loss_reject {
                AdmissionAction::AdmitMain
            } else if loss_small <= loss_reject {
                AdmissionAction::AdmitSmall
            } else {
                AdmissionAction::Reject
            }
        } else if loss_main <= loss_reject {
            AdmissionAction::AdmitMain
        } else {
            AdmissionAction::Reject
        };
        (chosen, loss_main, loss_small, loss_reject)
    }
}

/// Optional Galaxy-Brain `posterior_core` telemetry card summarizing the live
/// `A11` admission posterior, expected losses, and adaptive queue split.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PosteriorCoreCard {
    pub policy: EvictionPolicy,
    pub p_high_ppm: u64,
    pub p_med_ppm: u64,
    pub p_one_hit_ppm: u64,
    pub expected_loss_admit_main: u128,
    pub expected_loss_admit_small: u128,
    pub expected_loss_reject: u128,
    pub chosen_action: AdmissionAction,
    pub small_ratio_permille: u16,
    pub ghost_hit_rate_ppm: u64,
    pub promotion_rate_ppm: u64,
}

impl PosteriorCoreCard {
    /// Deterministic JSON object representation for `frankengit.e2e.v1` logs.
    #[must_use]
    pub fn to_json(&self) -> String {
        format!(
            "{{\"schema\":\"frankengit.posterior_core.s3_fifo.v1\",\"policy\":\"{}\",\"p_high_ppm\":{},\"p_med_ppm\":{},\"p_one_hit_ppm\":{},\"expected_loss_admit_main\":{},\"expected_loss_admit_small\":{},\"expected_loss_reject\":{},\"chosen_action\":\"{}\",\"small_ratio_permille\":{},\"ghost_hit_rate_ppm\":{},\"promotion_rate_ppm\":{}}}",
            self.policy.as_str(),
            self.p_high_ppm,
            self.p_med_ppm,
            self.p_one_hit_ppm,
            self.expected_loss_admit_main,
            self.expected_loss_admit_small,
            self.expected_loss_reject,
            self.chosen_action.as_str(),
            self.small_ratio_permille,
            self.ghost_hit_rate_ppm,
            self.promotion_rate_ppm,
        )
    }
}

/// Configuration for [`S3FifoCache`] and [`ShardedS3FifoCache`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct S3FifoConfig {
    /// Strict maximum resident byte budget across `Small + Main`. Zero disables caching.
    pub max_bytes: usize,
    /// Strict maximum resident entry count across `Small + Main`. Zero disables caching.
    pub max_entries: usize,
    /// Active replacement policy (`S3FifoAdaptive`, `S3FifoStatic`, or `LruBaseline`).
    pub policy: EvictionPolicy,
    /// Initial small-queue share in permille (`[50, 250]`, default `100` = 10%).
    pub small_ratio_permille: u16,
    /// Maximum compact 32-byte key digests retained in the `Ghost` ring.
    pub ghost_capacity: usize,
    /// Minimum small-queue evictions between adaptive split updates (hysteresis).
    pub hysteresis_window: u64,
    /// Compiled `A11` asymmetric admission loss matrix.
    pub loss_matrix: A11LossMatrix,
}

impl S3FifoConfig {
    /// Builds a validated configuration with sensible S3-FIFO defaults.
    #[must_use]
    pub fn new(max_bytes: usize, max_entries: usize, policy: EvictionPolicy) -> Self {
        Self {
            max_bytes,
            max_entries,
            policy,
            small_ratio_permille: DEFAULT_SMALL_RATIO_PERMILLE,
            ghost_capacity: max_entries.max(64),
            hysteresis_window: DEFAULT_HYSTERESIS_WINDOW,
            loss_matrix: A11LossMatrix::default(),
        }
    }

    #[must_use]
    pub const fn clamped_small_ratio_permille(&self) -> u16 {
        if self.small_ratio_permille < MIN_SMALL_RATIO_PERMILLE {
            MIN_SMALL_RATIO_PERMILLE
        } else if self.small_ratio_permille > MAX_SMALL_RATIO_PERMILLE {
            MAX_SMALL_RATIO_PERMILLE
        } else {
            self.small_ratio_permille
        }
    }
}

/// Outcome of attempting to insert an item into [`S3FifoCache`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum InsertOutcome {
    /// Updated an existing resident entry in place.
    Updated,
    /// Inserted into the probation `Small` queue.
    InsertedSmall,
    /// Inserted directly into the protected `Main` queue (ghost hit, high-reuse
    /// `A11` admission, or `LruBaseline`).
    InsertedMain,
    /// Bypassed/rejected because `weight_bytes > max_bytes` or cache is disabled.
    RejectedOversize,
    /// Rejected by the compiled `A11` asymmetric loss matrix (e.g., oversize
    /// one-hit-wonder under active scan pollution).
    RejectedByA11,
}

/// Observable derived-cache counters emitted in telemetry and tests.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct S3FifoStats {
    pub policy: EvictionPolicy,
    pub hits: u64,
    pub misses: u64,
    pub ghost_hits: u64,
    pub promotions: u64,
    pub evictions_small: u64,
    pub evictions_main: u64,
    pub evictions_lru: u64,
    pub oversize_bypasses: u64,
    pub a11_rejections: u64,
    pub entries_resident: usize,
    pub bytes_resident: usize,
    /// Largest simultaneous charge since construction, including before clears.
    pub peak_bytes_resident: usize,
    /// Configured charge ceiling. Allocator and queue overhead are excluded.
    pub max_cache_bytes: usize,
    pub small_entries: usize,
    pub small_bytes: usize,
    pub main_entries: usize,
    pub main_bytes: usize,
    pub ghost_entries: usize,
    pub small_ratio_permille: u16,
    pub posterior_card: PosteriorCoreCard,
}

impl S3FifoStats {
    /// Emits a structured `frankengit.e2e.v1` compatible JSON telemetry record.
    #[must_use]
    pub fn to_ndjson_json(&self, cache_name: &str) -> String {
        format!(
            "{{\"schema\":\"frankengit.e2e.v1\",\"kind\":\"cache_telemetry\",\"cache\":\"{}\",\"policy\":\"{}\",\"hits\":{},\"misses\":{},\"ghost_hits\":{},\"promotions\":{},\"evictions_small\":{},\"evictions_main\":{},\"evictions_lru\":{},\"oversize_bypasses\":{},\"a11_rejections\":{},\"entries_resident\":{},\"bytes_resident\":{},\"peak_bytes_resident\":{},\"max_cache_bytes\":{},\"small_entries\":{},\"main_entries\":{},\"ghost_entries\":{},\"small_ratio_permille\":{},\"posterior_core\":{}}}",
            cache_name,
            self.policy.as_str(),
            self.hits,
            self.misses,
            self.ghost_hits,
            self.promotions,
            self.evictions_small,
            self.evictions_main,
            self.evictions_lru,
            self.oversize_bypasses,
            self.a11_rejections,
            self.entries_resident,
            self.bytes_resident,
            self.peak_bytes_resident,
            self.max_cache_bytes,
            self.small_entries,
            self.main_entries,
            self.ghost_entries,
            self.small_ratio_permille,
            self.posterior_card.to_json(),
        )
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum QueueKind {
    Small,
    Main,
    Lru,
}

#[derive(Debug)]
struct QueueSlot<V> {
    value: V,
    digest: [u8; 32],
    weight_bytes: usize,
    freq: u8,
    queue: QueueKind,
    lru_seq: u64,
}

/// Compact key-only ghost ring storing ONLY 32-byte key digests (never values).
#[derive(Debug)]
struct GhostRing {
    capacity: usize,
    order: VecDeque<[u8; 32]>,
    // Only the latest position is live. A ghost hit removes the index entry
    // in O(1), leaving a stale position that must never evict a later copy.
    present: HashMap<[u8; 32], usize>,
    front: usize,
}

impl GhostRing {
    fn new(capacity: usize) -> Self {
        Self {
            capacity,
            order: VecDeque::new(),
            present: HashMap::new(),
            front: 0,
        }
    }

    #[cfg(test)]
    fn contains(&self, digest: &[u8; 32]) -> bool {
        self.present.contains_key(digest)
    }

    fn insert(&mut self, digest: [u8; 32]) {
        if self.capacity == 0 {
            return;
        }
        // Positions are relative to a bounded deque, so wrapping cannot
        // alias two positions still in the deque.
        self.present
            .insert(digest, self.front.wrapping_add(self.order.len()));
        self.order.push_back(digest);
        while self.present.len() > self.capacity {
            let Some(oldest) = self.order.pop_front() else {
                break;
            };
            if self.present.get(&oldest) == Some(&self.front) {
                self.present.remove(&oldest);
            }
            self.front = self.front.wrapping_add(1);
        }
        // Reindex live digests in FIFO order without a second ring or map.
        if self.order.len() > self.capacity.saturating_mul(2) {
            let mut position = self.front;
            self.order.retain(|d| {
                let live = self.present.get(d) == Some(&position);
                position = position.wrapping_add(1);
                live
            });
            self.front = 0;
            for (index, d) in self.order.iter().enumerate() {
                self.present.insert(*d, index);
            }
        }
    }

    fn remove(&mut self, digest: &[u8; 32]) -> bool {
        self.present.remove(digest).is_some()
    }

    fn clear(&mut self) {
        self.order.clear();
        self.present.clear();
        self.front = 0;
    }

    fn len(&self) -> usize {
        self.present.len()
    }
}

/// Reusable pure-Rust `#![forbid(unsafe_code)]` S3-FIFO cache with exact
/// byte-weight and entry-count ceilings, compact key-only ghost ring,
/// oversize-item bypass, compiled `A11` admission loss matrix, and exact
/// `LruBaseline` comparator.
#[derive(Debug)]
pub struct S3FifoCache<K, V> {
    config: S3FifoConfig,
    slots: HashMap<K, QueueSlot<V>>,
    small: VecDeque<K>,
    main: VecDeque<K>,
    ghost: GhostRing,
    /// Deterministic O(log N) LRU index used ONLY in `EvictionPolicy::LruBaseline`.
    lru_order: BTreeMap<u64, K>,
    lru_next_seq: u64,
    peak_bytes_resident: usize,
    small_bytes: usize,
    small_entries: usize,
    main_bytes: usize,
    main_entries: usize,
    small_ratio_permille: u16,
    hits: u64,
    misses: u64,
    ghost_hits: u64,
    promotions: u64,
    evictions_small: u64,
    evictions_main: u64,
    evictions_lru: u64,
    oversize_bypasses: u64,
    a11_rejections: u64,
    // Windowed counters for bounded hysteresis adaptation (integer only).
    window_small_evictions: u64,
    window_promotions: u64,
    window_ghost_hits: u64,
    window_misses: u64,
    smoothed_ghost_hit_ppm: u64,
    smoothed_promotion_ppm: u64,
    last_posterior_card: PosteriorCoreCard,
}

impl<K, V> S3FifoCache<K, V>
where
    K: Eq + Hash + Clone,
{
    /// Creates a new bounded S3-FIFO (or `LruBaseline`) cache.
    #[must_use]
    pub fn new(config: S3FifoConfig) -> Self {
        let small_ratio_permille = config.clamped_small_ratio_permille();
        let ghost_cap = config.ghost_capacity;
        let initial_card = Self::compute_posterior_card(
            config.policy,
            &config.loss_matrix,
            small_ratio_permille,
            250_000,
            250_000,
            true,
        );
        Self {
            config,
            slots: HashMap::new(),
            small: VecDeque::new(),
            main: VecDeque::new(),
            ghost: GhostRing::new(ghost_cap),
            lru_order: BTreeMap::new(),
            lru_next_seq: 1,
            peak_bytes_resident: 0,
            small_bytes: 0,
            small_entries: 0,
            main_bytes: 0,
            main_entries: 0,
            small_ratio_permille,
            hits: 0,
            misses: 0,
            ghost_hits: 0,
            promotions: 0,
            evictions_small: 0,
            evictions_main: 0,
            evictions_lru: 0,
            oversize_bypasses: 0,
            a11_rejections: 0,
            window_small_evictions: 0,
            window_promotions: 0,
            window_ghost_hits: 0,
            window_misses: 0,
            smoothed_ghost_hit_ppm: 250_000,
            smoothed_promotion_ppm: 250_000,
            last_posterior_card: initial_card,
        }
    }

    /// Configured eviction policy.
    #[must_use]
    pub const fn policy(&self) -> EvictionPolicy {
        self.config.policy
    }

    /// Strict resident byte ceiling.
    #[must_use]
    pub const fn max_bytes(&self) -> usize {
        self.config.max_bytes
    }

    /// Current resident bytes (`small_bytes + main_bytes`).
    #[must_use]
    pub const fn resident_bytes(&self) -> usize {
        self.small_bytes.saturating_add(self.main_bytes)
    }

    /// Current resident entry count.
    #[must_use]
    pub fn len(&self) -> usize {
        self.slots.len()
    }

    /// Returns `true` when zero entries are resident.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.slots.is_empty()
    }

    /// Target byte budget for the probation `Small` queue.
    #[must_use]
    pub const fn small_cap_bytes(&self) -> usize {
        let scaled =
            (self.config.max_bytes as u128 * self.small_ratio_permille as u128) / 1000_u128;
        if scaled == 0 && self.config.max_bytes > 0 {
            1
        } else {
            scaled as usize
        }
    }

    /// Target entry budget for the probation `Small` queue.
    #[must_use]
    pub const fn small_cap_entries(&self) -> usize {
        let scaled =
            (self.config.max_entries as u128 * self.small_ratio_permille as u128) / 1000_u128;
        if scaled == 0 && self.config.max_entries > 0 {
            1
        } else {
            scaled as usize
        }
    }

    /// Target byte budget for the protected `Main` queue.
    #[must_use]
    pub const fn main_cap_bytes(&self) -> usize {
        self.config.max_bytes.saturating_sub(self.small_cap_bytes())
    }

    /// Target entry budget for the protected `Main` queue.
    #[must_use]
    pub const fn main_cap_entries(&self) -> usize {
        self.config
            .max_entries
            .saturating_sub(self.small_cap_entries())
    }

    /// Per-entry oversize bypass ceiling (`small_cap_bytes / 4` when
    /// `small_cap_bytes >= 4`, else `max_bytes`). Entries exceeding this bypass
    /// `Small` so one giant blob cannot wipe out the 10% probation ring.
    #[must_use]
    pub const fn oversize_small_threshold(&self) -> usize {
        let small_cap = self.small_cap_bytes();
        if small_cap >= 4 {
            small_cap / 4
        } else {
            self.config.max_bytes
        }
    }

    /// Looks up `key`, bumping its saturated 2-bit frequency counter on hit
    /// (zero pointer manipulation in S3-FIFO) or refreshing recency in
    /// `LruBaseline`.
    pub fn get(&mut self, key: &K) -> Option<&V> {
        let policy = self.config.policy;
        let next_seq = self.lru_next_seq;
        if let Some(slot) = self.slots.get_mut(key) {
            self.hits = self.hits.saturating_add(1);
            slot.freq = slot.freq.saturating_add(1).min(MAX_ENTRY_FREQ);
            if policy == EvictionPolicy::LruBaseline {
                let old_seq = slot.lru_seq;
                slot.lru_seq = next_seq;
                self.lru_next_seq = next_seq.saturating_add(1);
                self.lru_order.remove(&old_seq);
                self.lru_order.insert(next_seq, key.clone());
            }
            return Some(&slot.value);
        }
        self.misses = self.misses.saturating_add(1);
        self.window_misses = self.window_misses.saturating_add(1);
        None
    }

    /// Non-mutating peek without affecting hits, misses, frequency, or LRU order.
    #[must_use]
    pub fn peek(&self, key: &K) -> Option<&V> {
        self.slots.get(key).map(|slot| &slot.value)
    }

    /// Inserts `(key, value)` with declared byte weight `weight_bytes` and
    /// canonical 32-byte digest `key_digest` (stored in `Ghost` upon small
    /// eviction; never stores `value` in `Ghost`).
    ///
    /// Strict byte-weight and entry-count caps are enforced BEFORE insertion.
    pub fn insert(
        &mut self,
        key: K,
        key_digest: [u8; 32],
        value: V,
        weight_bytes: usize,
    ) -> InsertOutcome {
        if self.config.max_bytes == 0 || self.config.max_entries == 0 {
            return InsertOutcome::RejectedOversize;
        }
        if weight_bytes > self.config.max_bytes {
            self.oversize_bypasses = self.oversize_bypasses.saturating_add(1);
            return InsertOutcome::RejectedOversize;
        }

        // In-place update if already resident.
        if let Some(existing_weight) = self.slots.get(&key).map(|s| s.weight_bytes) {
            if weight_bytes > existing_weight {
                // A larger replacement goes through normal admission and may
                // be rejected. Retire both the old charge and FIFO position.
                let _ = self.remove_slot(&key);
                return self.insert_fresh(key, key_digest, value, weight_bytes);
            }
            if let Some(slot) = self.slots.get_mut(&key) {
                let delta_down = existing_weight.saturating_sub(weight_bytes);
                slot.value = value;
                slot.digest = key_digest;
                slot.weight_bytes = weight_bytes;
                slot.freq = slot.freq.saturating_add(1).min(MAX_ENTRY_FREQ);
                match slot.queue {
                    QueueKind::Small => {
                        self.small_bytes = self.small_bytes.saturating_sub(delta_down);
                    }
                    QueueKind::Main | QueueKind::Lru => {
                        self.main_bytes = self.main_bytes.saturating_sub(delta_down);
                    }
                }
                if self.config.policy == EvictionPolicy::LruBaseline {
                    let old_seq = slot.lru_seq;
                    let next_seq = self.lru_next_seq;
                    self.lru_next_seq = next_seq.saturating_add(1);
                    slot.lru_seq = next_seq;
                    self.lru_order.remove(&old_seq);
                    self.lru_order.insert(next_seq, key);
                }
                return InsertOutcome::Updated;
            }
        }

        self.insert_fresh(key, key_digest, value, weight_bytes)
    }

    fn has_room_for(&self, incoming_bytes: usize) -> bool {
        // A saturating sum hides overflow when the limit is usize::MAX.
        self.slots.len() < self.config.max_entries
            && self
                .resident_bytes()
                .checked_add(incoming_bytes)
                .is_some_and(|total| total <= self.config.max_bytes)
    }

    fn insert_fresh(
        &mut self,
        key: K,
        key_digest: [u8; 32],
        value: V,
        weight_bytes: usize,
    ) -> InsertOutcome {
        if self.config.policy == EvictionPolicy::LruBaseline {
            self.evict_lru_for(weight_bytes);
            if !self.has_room_for(weight_bytes) {
                return InsertOutcome::RejectedOversize;
            }
            let seq = self.lru_next_seq;
            self.lru_next_seq = seq.saturating_add(1);
            self.lru_order.insert(seq, key.clone());
            self.slots.insert(
                key,
                QueueSlot {
                    value,
                    digest: key_digest,
                    weight_bytes,
                    freq: 0,
                    queue: QueueKind::Lru,
                    lru_seq: seq,
                },
            );
            self.main_bytes = self.main_bytes.saturating_add(weight_bytes);
            self.main_entries = self.main_entries.saturating_add(1);
            self.peak_bytes_resident = self.peak_bytes_resident.max(self.resident_bytes());
            return InsertOutcome::InsertedMain;
        }

        // Check compact 32-byte key-only Ghost ring first.
        let in_ghost = self.ghost.remove(&key_digest);
        if in_ghost {
            self.ghost_hits = self.ghost_hits.saturating_add(1);
            self.window_ghost_hits = self.window_ghost_hits.saturating_add(1);
        }

        let is_oversize_for_small = weight_bytes > self.oversize_small_threshold();
        let target_queue = if in_ghost {
            // Prematurely evicted item returning via Ghost -> admit directly to Main!
            self.last_posterior_card = Self::compute_posterior_card(
                self.config.policy,
                &self.config.loss_matrix,
                self.small_ratio_permille,
                PPM_SCALE,
                self.smoothed_promotion_ppm,
                !is_oversize_for_small,
            );
            QueueKind::Main
        } else if is_oversize_for_small {
            // Oversize item bypasses Small so a single giant blob can NEVER wipe
            // out the 10% probation ring; consult A11 loss matrix directly.
            self.oversize_bypasses = self.oversize_bypasses.saturating_add(1);
            let card = Self::compute_posterior_card(
                self.config.policy,
                &self.config.loss_matrix,
                self.small_ratio_permille,
                self.smoothed_ghost_hit_ppm,
                self.smoothed_promotion_ppm,
                false,
            );
            self.last_posterior_card = card;
            match card.chosen_action {
                AdmissionAction::AdmitMain => QueueKind::Main,
                AdmissionAction::AdmitSmall => QueueKind::Small,
                AdmissionAction::Reject => {
                    // Record key digest in ghost so a second access promotes it
                    // directly into Main!
                    self.ghost.insert(key_digest);
                    self.a11_rejections = self.a11_rejections.saturating_add(1);
                    return InsertOutcome::RejectedByA11;
                }
            }
        } else if self.config.policy == EvictionPolicy::S3FifoAdaptive {
            let card = Self::compute_posterior_card(
                self.config.policy,
                &self.config.loss_matrix,
                self.small_ratio_permille,
                self.smoothed_ghost_hit_ppm,
                self.smoothed_promotion_ppm,
                true,
            );
            self.last_posterior_card = card;
            match card.chosen_action {
                AdmissionAction::AdmitMain => QueueKind::Main,
                AdmissionAction::AdmitSmall => QueueKind::Small,
                AdmissionAction::Reject => {
                    // Even under severe scan pressure, admit to Small only if
                    // capacity isn't full; otherwise reject & record digest in ghost.
                    if self.has_room_for(weight_bytes) {
                        QueueKind::Small
                    } else {
                        self.ghost.insert(key_digest);
                        self.a11_rejections = self.a11_rejections.saturating_add(1);
                        return InsertOutcome::RejectedByA11;
                    }
                }
            }
        } else {
            QueueKind::Small
        };

        self.evict_s3_for(weight_bytes);
        if !self.has_room_for(weight_bytes) {
            return InsertOutcome::RejectedOversize;
        }

        let outcome = match target_queue {
            QueueKind::Small => {
                self.small.push_back(key.clone());
                self.slots.insert(
                    key,
                    QueueSlot {
                        value,
                        digest: key_digest,
                        weight_bytes,
                        freq: 0,
                        queue: QueueKind::Small,
                        lru_seq: 0,
                    },
                );
                self.small_bytes = self.small_bytes.saturating_add(weight_bytes);
                self.small_entries = self.small_entries.saturating_add(1);
                InsertOutcome::InsertedSmall
            }
            QueueKind::Main | QueueKind::Lru => {
                self.main.push_back(key.clone());
                self.slots.insert(
                    key,
                    QueueSlot {
                        value,
                        digest: key_digest,
                        weight_bytes,
                        freq: 0,
                        queue: QueueKind::Main,
                        lru_seq: 0,
                    },
                );
                self.main_bytes = self.main_bytes.saturating_add(weight_bytes);
                self.main_entries = self.main_entries.saturating_add(1);
                InsertOutcome::InsertedMain
            }
        };
        self.peak_bytes_resident = self.peak_bytes_resident.max(self.resident_bytes());
        outcome
    }

    fn evict_lru_for(&mut self, incoming_bytes: usize) {
        while !self.has_room_for(incoming_bytes) && !self.lru_order.is_empty() {
            let Some((&oldest_seq, _)) = self.lru_order.first_key_value() else {
                break;
            };
            if let Some(victim_key) = self.lru_order.remove(&oldest_seq)
                && let Some(removed) = self.slots.remove(&victim_key)
            {
                self.main_bytes = self.main_bytes.saturating_sub(removed.weight_bytes);
                self.main_entries = self.main_entries.saturating_sub(1);
                self.evictions_lru = self.evictions_lru.saturating_add(1);
            }
        }
    }

    fn evict_s3_for(&mut self, incoming_bytes: usize) {
        let mut guard_steps = self.slots.len().saturating_mul(5).saturating_add(16);
        while !self.has_room_for(incoming_bytes) && !self.slots.is_empty() && guard_steps > 0 {
            guard_steps -= 1;
            let prefer_small = self.main_entries == 0
                || self.small_bytes > self.small_cap_bytes()
                || self.small_entries > self.small_cap_entries();
            if prefer_small && self.small_entries > 0 {
                self.evict_one_small();
            } else if self.main_entries > 0 {
                self.evict_one_main();
            } else if self.small_entries > 0 {
                self.evict_one_small();
            } else {
                break;
            }
        }
        self.maybe_adapt_split();
    }

    fn evict_one_small(&mut self) {
        while let Some(key) = self.small.pop_front() {
            let Some(slot) = self.slots.get(&key) else {
                continue;
            };
            if slot.queue != QueueKind::Small {
                continue;
            }
            if slot.freq > 0 {
                // Promote hot entry from Small -> Main (resetting freq to 0).
                if let Some(slot_mut) = self.slots.get_mut(&key) {
                    let w = slot_mut.weight_bytes;
                    slot_mut.freq = 0;
                    slot_mut.queue = QueueKind::Main;
                    self.small_bytes = self.small_bytes.saturating_sub(w);
                    self.small_entries = self.small_entries.saturating_sub(1);
                    self.main_bytes = self.main_bytes.saturating_add(w);
                    self.main_entries = self.main_entries.saturating_add(1);
                    self.main.push_back(key);
                    self.promotions = self.promotions.saturating_add(1);
                    self.window_promotions = self.window_promotions.saturating_add(1);
                }
                // Keep Main within its target budget when Small promotes into it.
                if self.main_bytes > self.main_cap_bytes()
                    || self.main_entries > self.main_cap_entries()
                {
                    self.evict_one_main();
                }
                return;
            }
            // One-hit wonder: evict and insert ONLY its compact 32-byte digest into Ghost.
            if let Some(removed) = self.slots.remove(&key) {
                self.small_bytes = self.small_bytes.saturating_sub(removed.weight_bytes);
                self.small_entries = self.small_entries.saturating_sub(1);
                self.evictions_small = self.evictions_small.saturating_add(1);
                self.window_small_evictions = self.window_small_evictions.saturating_add(1);
                self.ghost.insert(removed.digest);
            }
            return;
        }
    }

    fn evict_one_main(&mut self) {
        let mut spins = self.main.len().saturating_mul(4).saturating_add(4);
        while let Some(key) = self.main.pop_front() {
            let Some(slot) = self.slots.get(&key) else {
                continue;
            };
            if slot.queue != QueueKind::Main {
                continue;
            }
            if slot.freq > 0 && spins > 0 {
                spins -= 1;
                if let Some(slot_mut) = self.slots.get_mut(&key) {
                    slot_mut.freq -= 1;
                }
                self.main.push_back(key);
                continue;
            }
            if let Some(removed) = self.slots.remove(&key) {
                self.main_bytes = self.main_bytes.saturating_sub(removed.weight_bytes);
                self.main_entries = self.main_entries.saturating_sub(1);
                self.evictions_main = self.evictions_main.saturating_add(1);
            }
            return;
        }
    }

    /// Bounded integer hysteresis adaptation of `small_ratio_permille` in
    /// `[50, 250]` (`[5%, 25%]`) driven by smoothed ghost-hit & promotion rates.
    fn maybe_adapt_split(&mut self) {
        let window_total = self
            .window_small_evictions
            .saturating_add(self.window_promotions);
        if window_total < self.config.hysteresis_window.max(1) {
            return;
        }
        let obs_promo_ppm = self
            .window_promotions
            .saturating_mul(PPM_SCALE)
            .checked_div(window_total)
            .unwrap_or(0)
            .min(PPM_SCALE);
        let ghost_denom = self.window_misses.max(self.window_ghost_hits).max(1);
        let obs_ghost_ppm = self
            .window_ghost_hits
            .saturating_mul(PPM_SCALE)
            .checked_div(ghost_denom)
            .unwrap_or(0)
            .min(PPM_SCALE);

        // Integer EWMA (alpha = 1/4) to smooth noise without floating point.
        self.smoothed_promotion_ppm = (self
            .smoothed_promotion_ppm
            .saturating_mul(3)
            .saturating_add(obs_promo_ppm))
            / 4;
        self.smoothed_ghost_hit_ppm = (self
            .smoothed_ghost_hit_ppm
            .saturating_mul(3)
            .saturating_add(obs_ghost_ppm))
            / 4;

        if self.config.policy == EvictionPolicy::S3FifoAdaptive {
            // High ghost-hit rate (> 15%) means items were evicted from Small
            // slightly too fast -> nudge Small up (+10 permille = +1%).
            // Very low ghost-hit rate (< 3%) and low promotion rate (< 10%)
            // means heavy one-hit scan regime -> nudge Small down (-10 permille)
            // so Main retains even more hot working set (up to 95%)!
            if self.smoothed_ghost_hit_ppm >= 150_000
                && self.small_ratio_permille < MAX_SMALL_RATIO_PERMILLE
            {
                self.small_ratio_permille = self
                    .small_ratio_permille
                    .saturating_add(10)
                    .min(MAX_SMALL_RATIO_PERMILLE);
            } else if self.smoothed_ghost_hit_ppm <= 30_000
                && self.smoothed_promotion_ppm <= 100_000
                && self.small_ratio_permille > MIN_SMALL_RATIO_PERMILLE
            {
                self.small_ratio_permille = self
                    .small_ratio_permille
                    .saturating_sub(10)
                    .max(MIN_SMALL_RATIO_PERMILLE);
            }
        }

        self.last_posterior_card = Self::compute_posterior_card(
            self.config.policy,
            &self.config.loss_matrix,
            self.small_ratio_permille,
            self.smoothed_ghost_hit_ppm,
            self.smoothed_promotion_ppm,
            true,
        );

        self.window_small_evictions = 0;
        self.window_promotions = 0;
        self.window_ghost_hits = 0;
        self.window_misses = 0;
    }

    const fn compute_posterior_card(
        policy: EvictionPolicy,
        loss_matrix: &A11LossMatrix,
        small_ratio_permille: u16,
        ghost_hit_rate_ppm: u64,
        promotion_rate_ppm: u64,
        allow_small: bool,
    ) -> PosteriorCoreCard {
        // Posterior calibration from smoothed integer rates:
        // - high_reuse increases with ghost hits (returning items) and strong promotions;
        // - med_reuse tracks promotion rate;
        // - one_hit_wonder captures the residual scan mass.
        let p_high = if ghost_hit_rate_ppm >= 800_000 {
            850_000
        } else {
            let h = ghost_hit_rate_ppm / 2 + promotion_rate_ppm / 4;
            if h > 800_000 { 800_000 } else { h }
        };
        let remaining_after_high = PPM_SCALE.saturating_sub(p_high);
        let raw_med = (promotion_rate_ppm / 2).saturating_add(ghost_hit_rate_ppm / 4);
        let p_med = if raw_med > remaining_after_high {
            remaining_after_high
        } else {
            raw_med
        };
        let p_one_hit = PPM_SCALE.saturating_sub(p_high.saturating_add(p_med));

        let (chosen_action, loss_main, loss_small, loss_reject) =
            loss_matrix.evaluate(p_high, p_med, p_one_hit, allow_small);
        PosteriorCoreCard {
            policy,
            p_high_ppm: p_high,
            p_med_ppm: p_med,
            p_one_hit_ppm: p_one_hit,
            expected_loss_admit_main: loss_main,
            expected_loss_admit_small: loss_small,
            expected_loss_reject: loss_reject,
            chosen_action,
            small_ratio_permille,
            ghost_hit_rate_ppm,
            promotion_rate_ppm,
        }
    }

    fn remove_slot(&mut self, key: &K) -> Option<QueueSlot<V>> {
        let removed = self.slots.remove(key)?;
        // Explicit invalidation and growing replacements can be followed by
        // immediate reinsertion. Unlink the old key here. Normal evictions
        // already pop the front and never need to search the queue.
        match removed.queue {
            QueueKind::Small => {
                self.small.retain(|queued| queued != key);
                self.small_bytes = self.small_bytes.saturating_sub(removed.weight_bytes);
                self.small_entries = self.small_entries.saturating_sub(1);
            }
            QueueKind::Main => {
                self.main.retain(|queued| queued != key);
                self.main_bytes = self.main_bytes.saturating_sub(removed.weight_bytes);
                self.main_entries = self.main_entries.saturating_sub(1);
            }
            QueueKind::Lru => {
                self.main_bytes = self.main_bytes.saturating_sub(removed.weight_bytes);
                self.main_entries = self.main_entries.saturating_sub(1);
                self.lru_order.remove(&removed.lru_seq);
            }
        }
        Some(removed)
    }

    /// Removes `key` if resident, returning its value.
    pub fn remove(&mut self, key: &K) -> Option<V> {
        self.remove_slot(key).map(|slot| slot.value)
    }

    /// Releases entries and ghost digests, retaining capacity and lifetime counters.
    pub fn clear(&mut self) {
        self.slots.clear();
        self.small.clear();
        self.main.clear();
        self.ghost.clear();
        self.lru_order.clear();
        self.small_bytes = 0;
        self.small_entries = 0;
        self.main_bytes = 0;
        self.main_entries = 0;
    }

    /// Captures point-in-time counters and latest `posterior_core` telemetry card.
    #[must_use]
    pub fn stats(&self) -> S3FifoStats {
        S3FifoStats {
            policy: self.config.policy,
            hits: self.hits,
            misses: self.misses,
            ghost_hits: self.ghost_hits,
            promotions: self.promotions,
            evictions_small: self.evictions_small,
            evictions_main: self.evictions_main,
            evictions_lru: self.evictions_lru,
            oversize_bypasses: self.oversize_bypasses,
            a11_rejections: self.a11_rejections,
            entries_resident: self.slots.len(),
            bytes_resident: self.resident_bytes(),
            peak_bytes_resident: self.peak_bytes_resident,
            max_cache_bytes: self.max_bytes(),
            small_entries: self.small_entries,
            small_bytes: self.small_bytes,
            main_entries: self.main_entries,
            main_bytes: self.main_bytes,
            ghost_entries: self.ghost.len(),
            small_ratio_permille: self.small_ratio_permille,
            posterior_card: self.last_posterior_card,
        }
    }
}

type DomainShard<K, V> = Mutex<S3FifoCache<CacheDomainKey<K>, V>>;

/// Power-of-2 sharded concurrent S3-FIFO cache keyed by [`CacheDomainKey`].
///
/// Routes keys using `fgit_crypto::sha256_digest` (zero `blake3` dep) across
/// independent shard mutexes with strictly synchronous short critical sections
/// (ZERO `.await` while holding any shard lock).
#[derive(Debug)]
pub struct ShardedS3FifoCache<K, V> {
    shards: Box<[DomainShard<K, V>]>,
    shard_mask: usize,
    total_max_bytes: usize,
    resident_bytes: AtomicUsize,
    peak_bytes_resident: AtomicUsize,
    policy: EvictionPolicy,
}

impl<K, V> ShardedS3FifoCache<K, V>
where
    K: Eq + Hash + Clone + CacheKeyBytes,
{
    /// Builds a sharded cache with `shard_count` (rounded up to a power of two,
    /// minimum 1) sharing `total_max_bytes` and `total_max_entries` evenly.
    #[must_use]
    pub fn new(
        total_max_bytes: usize,
        total_max_entries: usize,
        policy: EvictionPolicy,
        shard_count: usize,
    ) -> Self {
        let requested = shard_count.max(1).next_power_of_two();
        let count = if (total_max_bytes > 0 && total_max_bytes < requested)
            || (total_max_entries > 0 && total_max_entries < requested)
        {
            1
        } else {
            requested
        };
        let per_shard_bytes = if total_max_bytes == 0 {
            0
        } else {
            total_max_bytes / count
        };
        let per_shard_entries = if total_max_entries == 0 {
            0
        } else {
            total_max_entries / count
        };
        let mut shards = Vec::with_capacity(count);
        for _ in 0..count {
            shards.push(Mutex::new(S3FifoCache::new(S3FifoConfig::new(
                per_shard_bytes,
                per_shard_entries,
                policy,
            ))));
        }
        Self {
            shards: shards.into_boxed_slice(),
            shard_mask: count - 1,
            total_max_bytes,
            resident_bytes: AtomicUsize::new(0),
            peak_bytes_resident: AtomicUsize::new(0),
            policy,
        }
    }

    /// Configured shard count (always a power of two).
    #[must_use]
    pub const fn shard_count(&self) -> usize {
        self.shards.len()
    }

    /// Configured total byte ceiling across all shards.
    #[must_use]
    pub const fn max_bytes(&self) -> usize {
        self.total_max_bytes
    }

    /// Configured eviction policy.
    #[must_use]
    pub const fn policy(&self) -> EvictionPolicy {
        self.policy
    }

    const fn shard_index(&self, digest: &[u8; 32]) -> usize {
        let prefix = u64::from_be_bytes([
            digest[0], digest[1], digest[2], digest[3], digest[4], digest[5], digest[6], digest[7],
        ]);
        (prefix as usize) & self.shard_mask
    }

    /// Looks up a domain-tagged key and clones its value if resident.
    pub fn get_cloned(&self, key: &CacheDomainKey<K>) -> Option<V>
    where
        V: Clone,
    {
        if self.total_max_bytes == 0 {
            return None;
        }
        let digest = key.digest();
        let idx = self.shard_index(&digest);
        let mut guard = self.shards[idx].lock().ok()?;
        guard.get(key).cloned()
    }

    // Apply one net charge per shard mutation before unlocking. The atomic
    // total orders overlapping changes, even when shards peak at different
    // times. The mutexes publish entries, so counters need no memory fences.
    // Each shard is capped at total_max_bytes / shard_count.
    fn record_charge(&self, before: usize, after: usize) {
        if after > before {
            let delta = after - before;
            let total = self.resident_bytes.fetch_add(delta, Ordering::Relaxed) + delta;
            self.peak_bytes_resident.fetch_max(total, Ordering::Relaxed);
        } else if before > after {
            self.resident_bytes
                .fetch_sub(before - after, Ordering::Relaxed);
        }
    }

    /// Inserts a domain-tagged entry into its owning shard under strict byte
    /// and entry caps.
    pub fn insert(&self, key: CacheDomainKey<K>, value: V, weight_bytes: usize) -> InsertOutcome {
        if self.total_max_bytes == 0 {
            return InsertOutcome::RejectedOversize;
        }
        let digest = key.digest();
        let idx = self.shard_index(&digest);
        let Ok(mut guard) = self.shards[idx].lock() else {
            return InsertOutcome::RejectedOversize;
        };
        let before = guard.resident_bytes();
        let outcome = guard.insert(key, digest, value, weight_bytes);
        self.record_charge(before, guard.resident_bytes());
        outcome
    }

    /// Removes a domain-tagged key from its owning shard if present.
    pub fn remove(&self, key: &CacheDomainKey<K>) -> Option<V> {
        let digest = key.digest();
        let idx = self.shard_index(&digest);
        let mut guard = self.shards[idx].lock().ok()?;
        let before = guard.resident_bytes();
        let removed = guard.remove(key);
        self.record_charge(before, guard.resident_bytes());
        removed
    }

    /// Clears each shard in turn, retaining lifetime counters and queue capacity.
    pub fn clear(&self) {
        for shard in &self.shards {
            if let Ok(mut guard) = shard.lock() {
                let before = guard.resident_bytes();
                guard.clear();
                self.record_charge(before, 0);
            }
        }
    }

    /// Aggregates counters across all shards into one deterministic snapshot.
    #[must_use]
    pub fn stats(&self) -> S3FifoStats {
        // Collect in fixed order and hold until the peak and queue sizes are
        // sampled together. A rolling sum could combine mutually exclusive
        // charges across shards. Request operations only lock one shard.
        let guards: Vec<_> = self
            .shards
            .iter()
            .filter_map(|shard| shard.lock().ok())
            .collect();
        let mut agg = S3FifoStats {
            policy: self.policy,
            hits: 0,
            misses: 0,
            ghost_hits: 0,
            promotions: 0,
            evictions_small: 0,
            evictions_main: 0,
            evictions_lru: 0,
            oversize_bypasses: 0,
            a11_rejections: 0,
            entries_resident: 0,
            bytes_resident: 0,
            peak_bytes_resident: self.peak_bytes_resident.load(Ordering::Relaxed),
            max_cache_bytes: self.total_max_bytes,
            small_entries: 0,
            small_bytes: 0,
            main_entries: 0,
            main_bytes: 0,
            ghost_entries: 0,
            small_ratio_permille: DEFAULT_SMALL_RATIO_PERMILLE,
            posterior_card: S3FifoCache::<K, V>::compute_posterior_card(
                self.policy,
                &A11LossMatrix::default(),
                DEFAULT_SMALL_RATIO_PERMILLE,
                250_000,
                250_000,
                true,
            ),
        };
        let mut ratio_sum = 0_u64;
        let mut observed_shards = 0_u64;
        for guard in guards {
            let s = guard.stats();
            agg.hits = agg.hits.saturating_add(s.hits);
            agg.misses = agg.misses.saturating_add(s.misses);
            agg.ghost_hits = agg.ghost_hits.saturating_add(s.ghost_hits);
            agg.promotions = agg.promotions.saturating_add(s.promotions);
            agg.evictions_small = agg.evictions_small.saturating_add(s.evictions_small);
            agg.evictions_main = agg.evictions_main.saturating_add(s.evictions_main);
            agg.evictions_lru = agg.evictions_lru.saturating_add(s.evictions_lru);
            agg.oversize_bypasses = agg.oversize_bypasses.saturating_add(s.oversize_bypasses);
            agg.a11_rejections = agg.a11_rejections.saturating_add(s.a11_rejections);
            agg.entries_resident = agg.entries_resident.saturating_add(s.entries_resident);
            agg.bytes_resident = agg.bytes_resident.saturating_add(s.bytes_resident);
            agg.small_entries = agg.small_entries.saturating_add(s.small_entries);
            agg.small_bytes = agg.small_bytes.saturating_add(s.small_bytes);
            agg.main_entries = agg.main_entries.saturating_add(s.main_entries);
            agg.main_bytes = agg.main_bytes.saturating_add(s.main_bytes);
            agg.ghost_entries = agg.ghost_entries.saturating_add(s.ghost_entries);
            ratio_sum = ratio_sum.saturating_add(u64::from(s.small_ratio_permille));
            observed_shards = observed_shards.saturating_add(1);
            if observed_shards == 1 {
                agg.posterior_card = s.posterior_card;
            }
        }
        if let Some(avg) = ratio_sum.checked_div(observed_shards) {
            agg.small_ratio_permille = u16::try_from(avg).unwrap_or(DEFAULT_SMALL_RATIO_PERMILLE);
        }
        agg
    }
}

/// Frequency-aware route residency tracker for `node_lanes` / Smart HTTP
/// catalog routing (`max_resident_routes`), protecting hot reused routes from
/// one-hit cold-route scan bursts while supporting exact `LruBaseline` fallback.
#[derive(Debug)]
pub struct RouteResidencyEvictionTracker {
    policy: EvictionPolicy,
    /// Per-route S3-FIFO state keyed by canonical route path.
    routes: S3FifoCache<String, ()>,
}

impl RouteResidencyEvictionTracker {
    /// Creates a bounded route-residency eviction tracker for `max_resident_routes`.
    #[must_use]
    pub fn new(max_resident_routes: usize, policy: EvictionPolicy) -> Self {
        let cap = max_resident_routes.max(1);
        let mut cfg = S3FifoConfig::new(cap, cap, policy);
        cfg.ghost_capacity = cap.saturating_mul(2).max(16);
        Self {
            policy,
            routes: S3FifoCache::new(cfg),
        }
    }

    /// Records a route access (hit bumps frequency / recency; miss admits).
    pub fn touch_route(&mut self, route_path: &str) {
        let key = route_path.to_owned();
        if self.routes.get(&key).is_some() {
            return;
        }
        let mut h = Sha256Hasher::new();
        h.update(b"frankengit/route-residency/v1\0");
        h.update(route_path.as_bytes());
        let digest = h.finish();
        let _ = self.routes.insert(key, digest, (), 1);
    }

    /// Ranks idle resident routes from MOST evictable to LEAST evictable so
    /// excess routes above `max_resident_routes` evict one-hit cold routes in
    /// `Small` BEFORE hot reused routes in `Main` (or pure LRU in `LruBaseline`).
    #[must_use]
    pub fn eviction_priority_key(
        &self,
        route_path: &str,
        warm_reuses: u64,
        last_activity: std::time::Instant,
    ) -> (u8, u8, std::time::Instant) {
        if self.policy == EvictionPolicy::LruBaseline {
            return (0, 0, last_activity);
        }
        // Tier 0 = Small/probation or never-reused one-hit route (evict first!);
        // Tier 1 = Main/protected hot route (evict only after all one-hit routes).
        let (tier, freq) = match self.routes.slots.get(route_path) {
            Some(slot) if slot.queue == QueueKind::Main => (1_u8, slot.freq),
            Some(slot) if slot.freq > 0 || warm_reuses > 0 => (1_u8, slot.freq),
            _ if warm_reuses > 0 => (1_u8, 1_u8),
            _ => (0_u8, 0_u8),
        };
        (tier, freq, last_activity)
    }

    /// Current policy statistics.
    #[must_use]
    pub fn stats(&self) -> S3FifoStats {
        self.routes.stats()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use fgit_types::{GitOid, GitOidSha1, GitOidSha256};

    fn digest_u64(v: u64) -> [u8; 32] {
        let mut h = Sha256Hasher::new();
        h.update(&v.to_be_bytes());
        h.finish()
    }

    #[test]
    fn full_width_budget_distinguishes_exact_fit_from_one_byte_over() {
        for policy in [
            EvictionPolicy::LruBaseline,
            EvictionPolicy::S3FifoStatic,
            EvictionPolicy::S3FifoAdaptive,
        ] {
            let mut cache = S3FifoCache::new(S3FifoConfig::new(usize::MAX, 8, policy));
            // Use declared weights only. An oversized probation candidate may
            // need a second access via Ghost before it reaches Main.
            let weight = usize::MAX - 1;
            if cache.insert(1, digest_u64(1), (), weight) == InsertOutcome::RejectedByA11 {
                cache.insert(1, digest_u64(1), (), weight);
            }
            assert_eq!(cache.resident_bytes(), weight);
            cache.insert(2, digest_u64(2), (), 1);
            assert_eq!(cache.len(), 2);
            assert_eq!(cache.resident_bytes(), usize::MAX);
            assert_eq!(cache.stats().peak_bytes_resident, usize::MAX);
            cache.insert(3, digest_u64(3), (), 1);
            let actual = cache
                .slots
                .values()
                .map(|s| s.weight_bytes as u128)
                .sum::<u128>();
            assert_eq!(actual, cache.resident_bytes() as u128, "{policy:?}");
            assert!(actual <= usize::MAX as u128);
            assert_eq!(cache.peek(&3), Some(&()));
        }
    }

    #[test]
    fn invalidation_and_growth_do_not_leave_old_fifo_positions() {
        let mut cache = S3FifoCache::new(S3FifoConfig::new(4_000, 2, EvictionPolicy::S3FifoStatic));
        cache.insert(1, digest_u64(1), (), 10);
        cache.insert(2, digest_u64(2), (), 10);
        for weight in 11..=60 {
            assert_eq!(cache.remove(&1), Some(()));
            cache.insert(1, digest_u64(1), (), 10);
            cache.insert(1, digest_u64(1), (), weight);
            assert_eq!(cache.small.len(), 2);
        }
        cache.insert(3, digest_u64(3), (), 10);
        assert_eq!(cache.peek(&1), Some(&()));
        assert_eq!(cache.peek(&2), None);
        cache.insert(2, digest_u64(2), (), 10);
        assert_eq!(cache.main.len(), 1);
        assert_eq!(cache.remove(&2), Some(()));
        assert!(cache.main.is_empty());
    }

    #[test]
    fn ghost_reinsertion_uses_the_latest_eviction_position_even_after_compaction() {
        let mut ghost = GhostRing::new(2);
        ghost.front = usize::MAX - 1; // Cross the position wrap on reinsertion.
        let (a, b, c) = (digest_u64(1), digest_u64(2), digest_u64(3));
        ghost.insert(a);
        ghost.insert(b);
        assert!(ghost.remove(&a));
        ghost.insert(a);
        ghost.insert(c);
        assert!(ghost.contains(&a) && ghost.contains(&c));
        assert!(!ghost.contains(&b));
        for _ in 0..30 {
            assert!(ghost.remove(&a));
            ghost.insert(a);
            assert!(ghost.order.len() <= 4);
        }
        ghost.insert(b);
        assert!(ghost.contains(&a) && ghost.contains(&b));
        assert!(!ghost.contains(&c));
    }

    #[test]
    fn s3_fifo_promotes_hot_entries_rejects_one_hit_scan_and_beats_lru() {
        // Cache capacity = 100 entries (100 * 100 bytes = 10_000 bytes).
        // Hot working set = 60 keys accessed >= 2 times, followed by a 500-key
        // one-hit-wonder cold clone scan (5x cache size!).
        let run_workload = |policy: EvictionPolicy| -> (usize, S3FifoStats) {
            let mut cache = S3FifoCache::new(S3FifoConfig::new(10_000, 100, policy));
            // Populate and warm 60 hot keys (access twice so S3-FIFO promotes to Main).
            for k in 0_u64..60 {
                let _ = cache.insert(k, digest_u64(k), k, 100);
                assert_eq!(cache.get(&k), Some(&k));
                assert_eq!(cache.get(&k), Some(&k));
            }
            // Sweep 500 one-hit-wonder cold clone items through the cache!
            for cold in 1_000_u64..1_500 {
                assert_eq!(cache.get(&cold), None);
                let _ = cache.insert(cold, digest_u64(cold), cold, 100);
            }
            // Measure how many of the 60 hot keys survived the cold scan!
            let mut survived = 0_usize;
            for k in 0_u64..60 {
                if cache.get(&k) == Some(&k) {
                    survived += 1;
                }
            }
            (survived, cache.stats())
        };

        let (lru_survived, lru_stats) = run_workload(EvictionPolicy::LruBaseline);
        let (static_survived, static_stats) = run_workload(EvictionPolicy::S3FifoStatic);
        let (adaptive_survived, adaptive_stats) = run_workload(EvictionPolicy::S3FifoAdaptive);

        assert_eq!(
            lru_survived, 0,
            "LRU baseline suffers 100% scan pollution (evictions={})",
            lru_stats.evictions_lru
        );
        assert!(
            static_survived >= 50,
            "S3-FIFO Static must protect hot working set against 5x cold scan (survived={static_survived}/60, stats={static_stats:?})"
        );
        assert!(
            adaptive_survived >= 50,
            "S3-FIFO Adaptive must protect hot working set against 5x cold scan (survived={adaptive_survived}/60, stats={adaptive_stats:?})"
        );
        assert!(static_stats.promotions > 0);
        assert!(static_stats.evictions_small > 0);
        assert!(static_stats.bytes_resident <= 10_000);
        assert!(adaptive_stats.bytes_resident <= 10_000);
    }

    #[test]
    fn ghost_ring_readmits_prematurely_evicted_key_directly_to_main_without_storing_values() {
        let mut cfg = S3FifoConfig::new(4_000, 10, EvictionPolicy::S3FifoStatic);
        cfg.ghost_capacity = 32;
        let mut cache: S3FifoCache<u64, Vec<u8>> = S3FifoCache::new(cfg);

        // Insert key 7 once (100 bytes <= oversize_small_threshold=100 -> Small
        // with freq=0), then push 20 other keys so key 7 is evicted from Small
        // and its compact 32-byte digest lands in Ghost.
        assert_eq!(
            cache.insert(7, digest_u64(7), vec![0xAB; 100], 100),
            InsertOutcome::InsertedSmall
        );
        for other in 100_u64..120 {
            let _ = cache.insert(other, digest_u64(other), vec![0xCD; 100], 100);
        }
        assert!(cache.peek(&7).is_none(), "key 7 must have been evicted");
        assert!(
            cache.ghost.contains(&digest_u64(7)),
            "compact 32-byte digest of evicted key 7 must be in Ghost ring"
        );

        // Re-inserting key 7 hits Ghost and admits directly to Main!
        assert_eq!(
            cache.insert(7, digest_u64(7), vec![0xEF; 100], 100),
            InsertOutcome::InsertedMain
        );
        let stats = cache.stats();
        assert_eq!(stats.ghost_hits, 1);
        assert_eq!(stats.main_entries, 1);
        assert!(stats.bytes_resident <= 4_000);
    }

    #[test]
    fn strict_byte_ceiling_oversize_bypass_and_a11_loss_matrix_decisions() {
        // Verify A11 compiled asymmetric loss matrix exact decisions:
        let matrix = A11LossMatrix::default();
        // Pure high-reuse posterior -> AdmitMain (loss 1 vs 3 vs 30)
        assert_eq!(
            matrix.evaluate(PPM_SCALE, 0, 0, true).0,
            AdmissionAction::AdmitMain
        );
        // Pure medium-reuse posterior -> AdmitSmall (loss 2 vs 4 vs 8)
        assert_eq!(
            matrix.evaluate(0, PPM_SCALE, 0, true).0,
            AdmissionAction::AdmitSmall
        );
        // Pure one-hit-wonder posterior -> Reject (loss 1 vs 7 vs 18)
        assert_eq!(
            matrix.evaluate(0, 0, PPM_SCALE, true).0,
            AdmissionAction::Reject
        );

        // Cache cap = 10_000 bytes (Small cap = 1_000 bytes -> oversize threshold = 250 bytes).
        let mut cache: S3FifoCache<u64, Vec<u8>> = S3FifoCache::new(S3FifoConfig::new(
            10_000,
            100,
            EvictionPolicy::S3FifoAdaptive,
        ));
        // Item > max_bytes rejected immediately without panic or evicting anything.
        assert_eq!(
            cache.insert(1, digest_u64(1), vec![0_u8; 20_000], 20_000),
            InsertOutcome::RejectedOversize
        );
        assert_eq!(cache.len(), 0);
        assert_eq!(cache.resident_bytes(), 0);

        // Drive heavy one-hit-wonder scan so smoothed posteriors recognize scan regime.
        for i in 10_u64..200 {
            let _ = cache.insert(i, digest_u64(i), vec![1_u8; 100], 100);
        }
        // Oversize item (600 bytes > small_cap/4 = 250 bytes) bypasses Small and is
        // rejected on first sight by A11 (recording its 32-byte digest in Ghost).
        let first = cache.insert(999, digest_u64(999), vec![2_u8; 600], 600);
        assert_eq!(first, InsertOutcome::RejectedByA11);
        // On second sight (Ghost hit!), it is proven reused and admitted directly to Main!
        let second = cache.insert(999, digest_u64(999), vec![2_u8; 600], 600);
        assert_eq!(second, InsertOutcome::InsertedMain);
        assert!(cache.resident_bytes() <= 10_000);
        let stats = cache.stats();
        assert!(stats.oversize_bypasses >= 2);
        assert!(stats.a11_rejections >= 1);
        assert!(stats.ghost_hits >= 1);
        let ndjson = stats.to_ndjson_json("unit_test_cache");
        assert!(ndjson.contains("\"schema\":\"frankengit.e2e.v1\""));
        assert!(ndjson.contains("\"posterior_core\""));
    }

    #[test]
    fn sharded_domain_key_prevents_cross_tenant_and_sha1_sha256_aliasing() {
        let cache: ShardedS3FifoCache<GitOid, Vec<u8>> =
            ShardedS3FifoCache::new(64 * 1024, 256, EvictionPolicy::S3FifoAdaptive, 16);
        assert_eq!(cache.shard_count(), 16);

        let tenant_a = TenantId::from_bytes([0x11; 16]);
        let tenant_b = TenantId::from_bytes([0x22; 16]);
        let repo = RepositoryId::from_bytes([0x33; 16]);
        let sha1_oid = GitOid::Sha1(GitOidSha1::from_bytes([0xAA; 20]));
        let sha256_oid = GitOid::Sha256(GitOidSha256::from_bytes([0xAA; 32]));

        let k_a_sha1 = CacheDomainKey::new(
            tenant_a,
            repo,
            GitHashAlgorithm::Sha1,
            CacheKeyKind::ObjectDecode,
            sha1_oid,
        );
        let k_b_sha1 = CacheDomainKey::new(
            tenant_b,
            repo,
            GitHashAlgorithm::Sha1,
            CacheKeyKind::ObjectDecode,
            sha1_oid,
        );
        let k_a_sha256 = CacheDomainKey::new(
            tenant_a,
            repo,
            GitHashAlgorithm::Sha256,
            CacheKeyKind::ObjectDecode,
            sha256_oid,
        );

        assert_ne!(k_a_sha1.digest(), k_b_sha1.digest());
        assert_ne!(k_a_sha1.digest(), k_a_sha256.digest());

        let _ = cache.insert(k_a_sha1.clone(), b"secret-a-sha1".to_vec(), 13);
        let _ = cache.insert(k_b_sha1.clone(), b"secret-b-sha1".to_vec(), 13);
        let _ = cache.insert(k_a_sha256.clone(), b"secret-a-sha256".to_vec(), 15);

        assert_eq!(cache.get_cloned(&k_a_sha1), Some(b"secret-a-sha1".to_vec()));
        assert_eq!(cache.get_cloned(&k_b_sha1), Some(b"secret-b-sha1".to_vec()));
        assert_eq!(
            cache.get_cloned(&k_a_sha256),
            Some(b"secret-a-sha256".to_vec())
        );

        cache.clear();
        assert_eq!(cache.stats().entries_resident, 0);
        assert_eq!(cache.stats().bytes_resident, 0);
    }

    #[test]
    fn determinism_under_fixed_sequence_and_zero_capacity_disabled() {
        let mut a = S3FifoCache::new(S3FifoConfig::new(4096, 64, EvictionPolicy::S3FifoAdaptive));
        let mut b = S3FifoCache::new(S3FifoConfig::new(4096, 64, EvictionPolicy::S3FifoAdaptive));
        for step in 0_u64..400 {
            let key = if step % 3 == 0 {
                step % 15
            } else {
                1000 + step
            };
            let ga = a.get(&key).copied();
            let gb = b.get(&key).copied();
            assert_eq!(ga, gb);
            if ga.is_none() {
                assert_eq!(
                    a.insert(key, digest_u64(key), key, 128),
                    b.insert(key, digest_u64(key), key, 128)
                );
            }
        }
        assert_eq!(a.stats(), b.stats());

        let mut disabled: S3FifoCache<u64, u64> =
            S3FifoCache::new(S3FifoConfig::new(0, 0, EvictionPolicy::S3FifoAdaptive));
        assert_eq!(
            disabled.insert(1, digest_u64(1), 1, 8),
            InsertOutcome::RejectedOversize
        );
        assert_eq!(disabled.get(&1), None);
    }
}
