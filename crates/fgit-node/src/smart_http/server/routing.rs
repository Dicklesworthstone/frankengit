//! Fixed HTTP deployment routes, independent of canonical repository authority.
//!
//! A path selects exactly one already authenticated repository incarnation and
//! its live credential source. All adapters reuse that same profile; no URL
//! component is turned into a filesystem path, principal, or publication grant.

use std::collections::{BTreeMap, BTreeSet};
use std::net::TcpListener;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use fgit_types::{
    HeadGeneration, RepositoryAuthorityHeadId, RepositoryId, RepositoryIncarnationId, TenantId,
};
use fgit_wire::smart_http::HttpLimits;

use super::{
    Controllers, NodeSmartHttpRefusal, Profile, RepositoryHttpService, RepositoryHttpServices,
    invalid_configuration, lifetime,
};
pub use crate::node_lanes::{
    CatalogResidencyPolicy, CatalogResidencySnapshot, NodeLaneRefusal, RouteResidencyStats,
};
use crate::node_lanes::{EvictionBatch, HeadWatermark, NodeLanes, OpenConcurrencyLimiter};
use crate::{
    GitDaemonRepositoryPath, GitDaemonServerLimits, GitDaemonServerReceipt, NodeRefusal, OneNode,
    RepositoryResolutionInput, WriterWaitHistogram,
};

/// Result of diffing two validated HTTP repository catalogs by `(route, identity)`.
///
/// A route whose `(tenant_id, repository_id, incarnation)` changed counts as
/// both removed and added because the old node pool is retired and never reused.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct CatalogReloadDiff {
    pub routes_before: usize,
    pub routes_after: usize,
    pub added: usize,
    pub removed: usize,
}

/// Closed, non-disclosing refusal cause for a failed live catalog reload.
///
/// No variant ever carries a route path, filesystem path, tenant ID,
/// repository ID, incarnation ID, or credential material.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CatalogReloadFailure {
    ShuttingDown,
    InvalidReloadControl,
    ReadTableFailed,
    InvalidTableSyntax,
    RouteLimitExceeded,
    DuplicateRoute,
    DuplicateIdentity,
    OverlappingRoots,
    RoutePreparationFailed,
    CatalogValidationFailed,
}

impl CatalogReloadFailure {
    /// Stable closed string emitted as `cause` on `catalog_reload_refused`.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::ShuttingDown => "shutting_down",
            Self::InvalidReloadControl => "invalid_reload_control",
            Self::ReadTableFailed => "read_table_failed",
            Self::InvalidTableSyntax => "invalid_table_syntax",
            Self::RouteLimitExceeded => "route_limit_exceeded",
            Self::DuplicateRoute => "duplicate_route",
            Self::DuplicateIdentity => "duplicate_identity",
            Self::OverlappingRoots => "overlapping_roots",
            Self::RoutePreparationFailed => "route_preparation_failed",
            Self::CatalogValidationFailed => "catalog_validation_failed",
        }
    }
}

/// Result of polling an operator-owned catalog reload trigger from the accept loop.
pub enum CatalogReloadRequest {
    /// No reload was requested since the previous poll.
    None,
    /// A reload was requested and evaluated into either a validated route list
    /// ready for atomic swap or a closed non-disclosing refusal cause.
    Requested(Result<Vec<HttpRepositoryRoute>, CatalogReloadFailure>),
}

/// Computes the exact route/identity diff between two validated route lists.
#[must_use]
pub fn diff_catalog_routes(
    before: &[HttpRepositoryRoute],
    after: &[HttpRepositoryRoute],
) -> CatalogReloadDiff {
    let before_map: BTreeMap<&str, (TenantId, RepositoryId, RepositoryIncarnationId)> = before
        .iter()
        .map(|route| (route.path.as_str(), route.identity))
        .collect();
    let after_map: BTreeMap<&str, (TenantId, RepositoryId, RepositoryIncarnationId)> = after
        .iter()
        .map(|route| (route.path.as_str(), route.identity))
        .collect();
    diff_identity_maps(&before_map, &after_map)
}

fn diff_identity_maps<K: Ord, V: Eq>(
    before: &BTreeMap<K, V>,
    after: &BTreeMap<K, V>,
) -> CatalogReloadDiff {
    let mut added = 0_usize;
    let mut removed = 0_usize;
    for (path, identity) in before {
        if after.get(path) != Some(identity) {
            removed += 1;
        }
    }
    for (path, identity) in after {
        if before.get(path) != Some(identity) {
            added += 1;
        }
    }
    CatalogReloadDiff {
        routes_before: before.len(),
        routes_after: after.len(),
        added,
        removed,
    }
}

/// Computes the per-route idle node retention share for a validated catalog.
///
/// The global `max_in_flight` listener ceiling stays unchanged across reloads;
/// idle pool retention is redivided across the active route count.
#[must_use]
pub const fn idle_retention_per_route(max_in_flight: usize, route_count: usize) -> usize {
    match max_in_flight.checked_div(route_count) {
        Some(value) => value,
        None => 0,
    }
}

/// A finite catalog shares the listener's separate global concurrency bound.
pub const MAX_HTTP_REPOSITORY_ROUTES: usize = 64;

/// Independent deployment ceilings, never credential grants. Git reads still
/// require a read-scoped credential even when every optional service is off.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct HttpRepositoryServices {
    inner: RepositoryHttpServices,
}

impl HttpRepositoryServices {
    pub const NONE: Self = Self {
        inner: RepositoryHttpServices::NONE,
    };

    pub const ALL: Self = Self::NONE
        .with_receive(true)
        .with_issues(true)
        .with_outcomes(true)
        .with_pulls(true)
        .with_source(true);

    #[must_use]
    pub const fn with_receive(self, enabled: bool) -> Self {
        Self {
            inner: self.inner.with(RepositoryHttpService::Receive, enabled),
        }
    }

    #[must_use]
    pub const fn with_issues(self, enabled: bool) -> Self {
        Self {
            inner: self.inner.with(RepositoryHttpService::Issues, enabled),
        }
    }

    #[must_use]
    pub const fn with_outcomes(self, enabled: bool) -> Self {
        Self {
            inner: self.inner.with(RepositoryHttpService::Outcomes, enabled),
        }
    }

    #[must_use]
    pub const fn with_pulls(self, enabled: bool) -> Self {
        Self {
            inner: self.inner.with(RepositoryHttpService::Pulls, enabled),
        }
    }

    #[must_use]
    pub const fn with_source(self, enabled: bool) -> Self {
        Self {
            inner: self.inner.with(RepositoryHttpService::Source, enabled),
        }
    }

    #[must_use]
    pub const fn receive(self) -> bool {
        self.inner.contains(RepositoryHttpService::Receive)
    }

    #[must_use]
    pub const fn issues(self) -> bool {
        self.inner.contains(RepositoryHttpService::Issues)
    }

    #[must_use]
    pub const fn outcomes(self) -> bool {
        self.inner.contains(RepositoryHttpService::Outcomes)
    }

    #[must_use]
    pub const fn pulls(self) -> bool {
        self.inner.contains(RepositoryHttpService::Pulls)
    }

    #[must_use]
    pub const fn source(self) -> bool {
        self.inner.contains(RepositoryHttpService::Source)
    }

    #[must_use]
    pub const fn intersect(self, other: Self) -> Self {
        Self {
            inner: RepositoryHttpServices(self.inner.0 & other.inner.0),
        }
    }

    #[must_use]
    pub const fn union(self, other: Self) -> Self {
        Self {
            inner: RepositoryHttpServices(self.inner.0 | other.inner.0),
        }
    }
}

impl From<HttpRepositoryServices> for RepositoryHttpServices {
    fn from(services: HttpRepositoryServices) -> Self {
        services.inner
    }
}

/// One exact route with its captured canonical identity and deployment bounds.
///
/// Credential files remain live and are reloaded by ordinary request
/// authentication. Changing catalog membership or an incarnation requires a
/// new catalog. Cloning a route does not grant additional repository authority.
#[derive(Clone)]
pub struct HttpRepositoryRoute {
    path: String,
    root: PathBuf,
    identity: (TenantId, RepositoryId, RepositoryIncarnationId),
    initial_head: Option<(HeadGeneration, RepositoryAuthorityHeadId)>,
    profile: Profile,
}

impl std::fmt::Debug for HttpRepositoryRoute {
    fn fmt(&self, out: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        out.debug_struct("HttpRepositoryRoute")
            .field("path", &self.path)
            .field("identity", &self.identity)
            .finish_non_exhaustive()
    }
}

impl HttpRepositoryRoute {
    /// Require `/tenant/repository` with two literal ASCII slug components.
    /// Case and an optional `.git` suffix are significant; percent decoding,
    /// path normalization, nested routes and alias fallback are not performed.
    pub fn validate_path(path: &str) -> Result<(), NodeSmartHttpRefusal> {
        if path.len() > 512 {
            return Err(invalid_configuration(
                "HTTP repository route exceeds 512 bytes",
            ));
        }
        let Some(path) = path.strip_prefix('/') else {
            return Err(invalid_configuration(
                "HTTP repository route must start with /",
            ));
        };
        let mut components = path.split('/');
        for _ in 0..2 {
            let component = components.next().ok_or_else(|| {
                invalid_configuration("HTTP repository route requires /tenant/repository")
            })?;
            if component.is_empty()
                || component == "."
                || component == ".."
                || component.starts_with('-')
                || !component
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || b"._-".contains(&byte))
            {
                return Err(invalid_configuration(
                    "invalid HTTP repository route component",
                ));
            }
        }
        if components.next().is_some() {
            return Err(invalid_configuration(
                "HTTP repository route requires /tenant/repository",
            ));
        }
        Ok(())
    }

    /// Capture a serving node, the exact incarnation and a validated live
    /// credential table. No node is initialized and no repository state changes.
    pub fn try_new(
        path: String,
        node: &OneNode,
        credentials_file: &Path,
        services: HttpRepositoryServices,
    ) -> Result<Self, NodeSmartHttpRefusal> {
        Self::validate_path(&path)?;
        if node.cell_state() != fgit_types::cell::CellState::Serving {
            return Err(invalid_configuration(
                "HTTP route requires a serving repository",
            ));
        }
        let root = node
            .service_config
            .storage_root
            .canonicalize()
            .map_err(|error| super::io_error("resolve HTTP repository root", error))?;
        let mut profile = node.smart_http_profile(
            node.smart_http_credentials_source(credentials_file),
            services.into(),
            0,
        )?;
        profile.config.storage_root.clone_from(&root);
        profile.config.git_daemon_repository_path = GitDaemonRepositoryPath::parse(path.as_bytes())
            .map_err(|_| invalid_configuration("invalid HTTP repository route"))?;
        profile.route = path.as_bytes().to_vec();
        // Capturing a route never retains a node. The listener replaces this
        // empty pool with its share of the global idle retention allowance.
        profile.nodes = Arc::new(NodeLanes::new(
            profile.config.clone(),
            0,
            "routed Smart HTTP",
        ));
        profile.identity_nodes = profile.config.identity_authority().map(|identity_cfg| {
            let mut id_cfg = identity_cfg.to_node_config();
            if let Some(cap) = profile.config.capacity_quota() {
                id_cfg = id_cfg.with_capacity_quota(cap.clone());
            }
            Arc::new(NodeLanes::new(id_cfg, 0, "routed Smart HTTP Identity"))
        });
        let initial_head = capture_initial_head(node);
        Ok(Self {
            path,
            root,
            identity: (
                node.tenant_id,
                node.repository_id,
                node.repository_incarnation_id(),
            ),
            initial_head,
            profile,
        })
    }

    /// Capture a serving node using canonical-only credentials (`fg_pat_` /
    /// `fg_ses_` / `fgagent_`) with no static or file-based credential table.
    pub fn try_new_canonical(
        path: String,
        node: &OneNode,
        services: HttpRepositoryServices,
    ) -> Result<Self, NodeSmartHttpRefusal> {
        Self::validate_path(&path)?;
        if node.cell_state() != fgit_types::cell::CellState::Serving {
            return Err(invalid_configuration(
                "HTTP route requires a serving repository",
            ));
        }
        let root = node
            .service_config
            .storage_root
            .canonicalize()
            .map_err(|error| super::io_error("resolve HTTP repository root", error))?;
        let mut profile = node.smart_http_profile(
            super::credentials::CredentialSource::CanonicalOnly,
            services.into(),
            0,
        )?;
        profile.config.storage_root.clone_from(&root);
        profile.config.git_daemon_repository_path = GitDaemonRepositoryPath::parse(path.as_bytes())
            .map_err(|_| invalid_configuration("invalid HTTP repository route"))?;
        profile.route = path.as_bytes().to_vec();
        profile.nodes = Arc::new(NodeLanes::new(
            profile.config.clone(),
            0,
            "routed Smart HTTP",
        ));
        profile.identity_nodes = profile.config.identity_authority().map(|identity_cfg| {
            let mut id_cfg = identity_cfg.to_node_config();
            if let Some(cap) = profile.config.capacity_quota() {
                id_cfg = id_cfg.with_capacity_quota(cap.clone());
            }
            Arc::new(NodeLanes::new(id_cfg, 0, "routed Smart HTTP Identity"))
        });
        let initial_head = capture_initial_head(node);
        Ok(Self {
            path,
            root,
            identity: (
                node.tenant_id,
                node.repository_id,
                node.repository_incarnation_id(),
            ),
            initial_head,
            profile,
        })
    }

    /// Bind this route to a shared canonical identity/account authority store
    /// (`frankengit-epic-zy8q.26`).
    #[must_use]
    pub fn with_identity_authority(mut self, identity: crate::IdentityAuthorityConfig) -> Self {
        let mut id_cfg = identity.to_node_config();
        if let Some(cap) = self.profile.config.capacity_quota() {
            id_cfg = id_cfg.with_capacity_quota(cap.clone());
        }
        let lanes = Arc::new(NodeLanes::new(id_cfg, 0, "routed Smart HTTP Identity"));
        self.profile.config = self.profile.config.with_identity_authority(identity);
        // Rebuild `profile.nodes` so leased repository nodes inherit the
        // attached `identity_authority` (for cross-store deprovisioning,
        // owner lifecycle, and capacity-account lookups).
        self.profile.nodes = Arc::new(NodeLanes::new(
            self.profile.config.clone(),
            0,
            "routed Smart HTTP",
        ));
        self.profile.identity_nodes = Some(lanes);
        self
    }

    /// Bind this route to an operator-owned capacity-quota state directory
    /// (`frankengit-epic-zy8q.38`).
    #[must_use]
    pub fn with_capacity_quota(mut self, capacity: crate::CapacityQuotaConfig) -> Self {
        self.profile.config = self.profile.config.with_capacity_quota(capacity);
        self.profile.nodes = Arc::new(NodeLanes::new(
            self.profile.config.clone(),
            0,
            "routed Smart HTTP",
        ));
        self.profile.identity_nodes =
            self.profile
                .config
                .identity_authority()
                .map(|identity_cfg| {
                    let mut id_cfg = identity_cfg.to_node_config();
                    if let Some(cap) = self.profile.config.capacity_quota() {
                        id_cfg = id_cfg.with_capacity_quota(cap.clone());
                    }
                    Arc::new(NodeLanes::new(id_cfg, 0, "routed Smart HTTP Identity"))
                });
        self
    }

    /// Validate the entire startup snapshot before announcing readiness.
    /// Repositories may share an ID across tenants, but not a canonical storage
    /// tree or full identity. One listener has one ingress timeout and origin
    /// policy; neither may be selected by unauthenticated request bytes.
    pub fn validate_catalog(routes: &[Self]) -> Result<(), NodeSmartHttpRefusal> {
        let Some(first) = routes.first() else {
            return Err(invalid_configuration(
                "HTTP catalog requires 1..64 repositories",
            ));
        };
        if routes.len() > MAX_HTTP_REPOSITORY_ROUTES {
            return Err(invalid_configuration(
                "HTTP catalog requires 1..64 repositories",
            ));
        }
        let mut paths = BTreeSet::new();
        let mut identities = BTreeSet::new();
        let mut roots: Vec<&Path> = Vec::new();
        for route in routes {
            Self::validate_path(&route.path)?;
            if !paths.insert(&route.path) {
                return Err(invalid_configuration("duplicate HTTP repository route"));
            }
            if !identities.insert(route.identity) {
                return Err(invalid_configuration("duplicate HTTP repository identity"));
            }
            if roots
                .iter()
                .any(|root| route.root.starts_with(root) || root.starts_with(&route.root))
            {
                return Err(invalid_configuration("overlapping HTTP repository roots"));
            }
            roots.push(&route.root);
            if route.profile.timeout.duration() != first.profile.timeout.duration()
                || route.profile.config.http_trusted_origin()
                    != first.profile.config.http_trusted_origin()
            {
                return Err(invalid_configuration(
                    "HTTP routes must share a session timeout and trusted origin",
                ));
            }
            route
                .profile
                .credentials
                .validate()
                .map_err(super::credential_error)?;
        }
        Ok(())
    }
}

/// Identity store and capacity settings that decide which routes share a pool.
type IdentityPoolKey = (
    crate::IdentityAuthorityConfig,
    Option<crate::CapacityQuotaConfig>,
);

/// Repository ID of [`Profiles::stand_in_for_absent`]; no repository has it.
const NO_REPOSITORY: RepositoryId = RepositoryId::from_bytes([0xff; 16]);

/// Single-repository callers retain their existing route and response contract.
/// Catalog callers select one exact profile from the bounded request target.
pub(super) enum Profiles {
    Single(Profile),
    Routed {
        routes: BTreeMap<String, Profile>,
        ingress: HttpLimits,
        residency: Option<CatalogResidencyPolicy>,
        open_limiter: Arc<OpenConcurrencyLimiter>,
        eviction_tracker: Mutex<crate::s3_fifo::RouteResidencyEvictionTracker>,
    },
}

fn capture_initial_head(node: &OneNode) -> Option<(HeadGeneration, RepositoryAuthorityHeadId)> {
    node.runtime().block_on(async {
        let auth = node.authenticate_authority_head().await.ok()?;
        let generation = auth.receipt().generation();
        let body = auth.body().ok()?;
        let id = fgit_authority::authority_head_identity(&body).ok()?;
        Some((generation, id))
    })
}

impl Profiles {
    pub(super) const fn single(profile: Profile) -> Self {
        Self::Single(profile)
    }

    pub(super) fn routed(
        routes: Vec<HttpRepositoryRoute>,
        max_in_flight: usize,
    ) -> Result<Self, NodeSmartHttpRefusal> {
        Self::routed_with_residency(routes, max_in_flight, None)
    }

    pub(super) fn routed_with_residency(
        routes: Vec<HttpRepositoryRoute>,
        max_in_flight: usize,
        residency: Option<CatalogResidencyPolicy>,
    ) -> Result<Self, NodeSmartHttpRefusal> {
        Self::routed_with_residency_and_watermarks(
            routes,
            max_in_flight,
            residency,
            &BTreeMap::new(),
        )
    }

    pub(super) fn extract_watermarks(
        &self,
    ) -> BTreeMap<(TenantId, RepositoryId, Option<RepositoryIncarnationId>), HeadWatermark> {
        let mut out = BTreeMap::new();
        match self {
            Self::Single(profile) => {
                if let Some(wm) = profile.nodes.current_watermark() {
                    out.insert(
                        (
                            profile.config.tenant_id,
                            profile.config.repository_id,
                            profile
                                .config
                                .resolution_input
                                .map(RepositoryResolutionInput::repository_incarnation_id),
                        ),
                        wm,
                    );
                }
            }
            Self::Routed { routes, .. } => {
                for profile in routes.values() {
                    if let Some(wm) = profile.nodes.current_watermark() {
                        out.insert(
                            (
                                profile.config.tenant_id,
                                profile.config.repository_id,
                                profile
                                    .config
                                    .resolution_input
                                    .map(RepositoryResolutionInput::repository_incarnation_id),
                            ),
                            wm,
                        );
                    }
                }
            }
        }
        out
    }

    pub(super) fn routed_with_residency_and_watermarks(
        routes: Vec<HttpRepositoryRoute>,
        max_in_flight: usize,
        residency: Option<CatalogResidencyPolicy>,
        carried_watermarks: &BTreeMap<
            (TenantId, RepositoryId, Option<RepositoryIncarnationId>),
            HeadWatermark,
        >,
    ) -> Result<Self, NodeSmartHttpRefusal> {
        HttpRepositoryRoute::validate_catalog(&routes)?;
        let base_idle = idle_retention_per_route(max_in_flight, routes.len());
        let idle_capacity = if residency.is_some() {
            base_idle.max(1)
        } else {
            base_idle
        };
        let open_limiter = Arc::new(OpenConcurrencyLimiter::new(
            residency.map_or(max_in_flight.max(1), |policy| policy.max_concurrent_opens),
        ));
        let idle_hint = residency.map(|policy| policy.route_idle_timeout);
        let mut ingress = routes[0].profile.http;
        let mut selected = BTreeMap::new();
        // One pool for each identity store, however many routes use it. With a
        // pool for each route, a store that fails would answer some routes from
        // an open node and refuse others, which tells the routes apart.
        let mut identity_pools: Vec<(IdentityPoolKey, Arc<NodeLanes>)> = Vec::new();
        for route in routes {
            let mut profile = route.profile;
            ingress.max_body_bytes = ingress.max_body_bytes.max(profile.http.max_body_bytes);
            ingress.max_body_wire_bytes = ingress
                .max_body_wire_bytes
                .max(profile.http.max_body_wire_bytes);
            let lanes = Arc::new(NodeLanes::with_limiter(
                profile.config.clone(),
                idle_capacity,
                Arc::clone(&open_limiter),
                idle_hint,
                "routed Smart HTTP",
            ));
            let wm_key = (
                profile.config.tenant_id,
                profile.config.repository_id,
                profile
                    .config
                    .resolution_input
                    .map(RepositoryResolutionInput::repository_incarnation_id),
            );
            if let Some(carried) = carried_watermarks.get(&wm_key) {
                lanes.seed_acknowledged_head(carried.generation, carried.head_id);
            }
            if let Some((generation, head_id)) = route.initial_head {
                lanes.seed_acknowledged_head(generation, head_id);
            }
            profile.nodes = lanes;
            profile.identity_nodes = profile.config.identity_authority().map(|identity_cfg| {
                let key = (
                    identity_cfg.clone(),
                    profile.config.capacity_quota().cloned(),
                );
                if let Some((_, lanes)) = identity_pools.iter().find(|(known, _)| *known == key) {
                    return Arc::clone(lanes);
                }
                let mut id_cfg = identity_cfg.to_node_config();
                if let Some(cap) = profile.config.capacity_quota() {
                    id_cfg = id_cfg.with_capacity_quota(cap.clone());
                }
                let lanes = Arc::new(NodeLanes::with_limiter(
                    id_cfg,
                    max_in_flight.max(1),
                    Arc::clone(&open_limiter),
                    idle_hint,
                    "routed Smart HTTP Identity",
                ));
                identity_pools.push((key, Arc::clone(&lanes)));
                lanes
            });
            selected.insert(route.path, profile);
        }
        let eviction_tracker = Mutex::new(crate::s3_fifo::RouteResidencyEvictionTracker::new(
            residency.map_or(16, |p| p.max_resident_routes),
            residency.map_or(crate::s3_fifo::EvictionPolicy::S3FifoAdaptive, |p| {
                p.eviction_policy
            }),
        ));
        Ok(Self::Routed {
            routes: selected,
            ingress,
            residency,
            open_limiter,
            eviction_tracker,
        })
    }

    /// Extracts idle routes past `route_idle_timeout` and trims excess idle
    /// routes down to `max_resident_routes` using the configured S3-FIFO (or
    /// `LruBaseline`) route eviction policy without running synchronous
    /// `OneNode::shutdown` on the accept thread.
    pub(super) fn begin_evict_idle_routes(&self) -> Vec<EvictionBatch> {
        let Self::Routed {
            routes,
            residency: Some(policy),
            eviction_tracker,
            ..
        } = self
        else {
            return Vec::new();
        };
        let mut batches = Vec::new();
        for profile in routes.values() {
            if let Some(batch) = profile
                .nodes
                .begin_evict_idle_older_than(policy.route_idle_timeout)
            {
                batches.push(batch);
            }
            if let Some(id_lanes) = &profile.identity_nodes
                && let Some(batch) = id_lanes.begin_evict_idle_older_than(policy.route_idle_timeout)
            {
                batches.push(batch);
            }
        }
        // Enforce global `max_resident_routes` cap across resident routes
        // (S3-FIFO protects hot reused routes over one-hit cold route bursts,
        // with deterministic route-path tie-break and exact LruBaseline rollback).
        let mut active_routes = 0_usize;
        let mut resident_idle: Vec<(u8, u8, std::time::Instant, &str, &Profile)> = Vec::new();
        let tracker_guard = eviction_tracker.lock().ok();
        for (path, profile) in routes {
            let stats = profile.nodes.residency_stats();
            if stats.active_leases > 0 {
                active_routes = active_routes.saturating_add(1);
            } else if stats.idle_nodes > 0 {
                let last_act = profile.nodes.last_activity();
                let (tier, freq, ts) = tracker_guard.as_ref().map_or((0, 0, last_act), |t| {
                    t.eviction_priority_key(path.as_str(), stats.warm_reuses, last_act)
                });
                resident_idle.push((tier, freq, ts, path.as_str(), profile));
            }
        }
        drop(tracker_guard);
        let idle_budget = policy.max_resident_routes.saturating_sub(active_routes);
        if resident_idle.len() > idle_budget {
            resident_idle.sort_by(|a, b| {
                a.0.cmp(&b.0)
                    .then_with(|| a.1.cmp(&b.1))
                    .then_with(|| a.2.cmp(&b.2))
                    .then_with(|| a.3.cmp(b.3))
            });
            let excess = resident_idle.len() - idle_budget;
            for (_, _, _, _, profile) in resident_idle.into_iter().take(excess) {
                // The identity pool stays: the routes that remain use it too.
                // Its own idle timeout above still closes it.
                if let Some(batch) = profile.nodes.begin_evict_idle_older_than(Duration::ZERO) {
                    batches.push(batch);
                }
            }
        }
        batches
    }

    /// Captures point-in-time aggregate and per-route residency metrics.
    pub(super) fn residency_snapshot(&self) -> CatalogResidencySnapshot {
        match self {
            Self::Single(profile) => {
                let stats = profile.nodes.residency_stats();
                let mut routes = BTreeMap::new();
                routes.insert(String::from_utf8_lossy(&profile.route).into_owned(), stats);
                CatalogResidencySnapshot {
                    policy: None,
                    route_count: 1,
                    resident_routes: usize::from(stats.idle_nodes > 0 || stats.active_leases > 0),
                    dormant_routes: usize::from(stats.is_dormant),
                    active_routes: usize::from(stats.active_leases > 0),
                    peak_in_flight_opens: usize::from(stats.total_opens > 0),
                    current_in_flight_opens: 0,
                    total_cold_wakes: stats.cold_wakes,
                    total_warm_reuses: stats.warm_reuses,
                    total_coalesced_waiters: stats.coalesced_waiters,
                    total_opens: stats.total_opens,
                    total_evictions: stats.evictions,
                    evicted_routes: usize::from(stats.evictions > 0),
                    total_disposable_cache_resets: stats.disposable_cache_resets,
                    total_cancelled_opens: stats.cancelled_opens,
                    total_stale_routing_refusals: stats.stale_routing_refusals,
                    total_unavailable_root_refusals: stats.unavailable_root_refusals,
                    total_racing_close_reclaims: stats.racing_close_reclaims,
                    routes,
                }
            }
            Self::Routed {
                routes,
                residency,
                open_limiter,
                ..
            } => {
                let mut per_route = BTreeMap::new();
                let mut resident_routes = 0_usize;
                let mut dormant_routes = 0_usize;
                let mut active_routes = 0_usize;
                let mut total_cold_wakes = 0_u64;
                let mut total_warm_reuses = 0_u64;
                let mut total_coalesced_waiters = 0_u64;
                let mut total_opens = 0_u64;
                let mut total_evictions = 0_u64;
                let mut evicted_routes = 0_usize;
                let mut total_disposable_cache_resets = 0_u64;
                let mut total_cancelled_opens = 0_u64;
                let mut total_stale_routing_refusals = 0_u64;
                let mut total_unavailable_root_refusals = 0_u64;
                let mut total_racing_close_reclaims = 0_u64;
                for (path, profile) in routes {
                    let stats = profile.nodes.residency_stats();
                    if stats.idle_nodes > 0 || stats.active_leases > 0 {
                        resident_routes += 1;
                    }
                    if stats.is_dormant {
                        dormant_routes += 1;
                    }
                    if stats.active_leases > 0 {
                        active_routes += 1;
                    }
                    if stats.evictions > 0 {
                        evicted_routes += 1;
                    }
                    total_cold_wakes = total_cold_wakes.saturating_add(stats.cold_wakes);
                    total_warm_reuses = total_warm_reuses.saturating_add(stats.warm_reuses);
                    total_coalesced_waiters =
                        total_coalesced_waiters.saturating_add(stats.coalesced_waiters);
                    total_opens = total_opens.saturating_add(stats.total_opens);
                    total_evictions = total_evictions.saturating_add(stats.evictions);
                    total_disposable_cache_resets =
                        total_disposable_cache_resets.saturating_add(stats.disposable_cache_resets);
                    total_cancelled_opens =
                        total_cancelled_opens.saturating_add(stats.cancelled_opens);
                    total_stale_routing_refusals =
                        total_stale_routing_refusals.saturating_add(stats.stale_routing_refusals);
                    total_unavailable_root_refusals = total_unavailable_root_refusals
                        .saturating_add(stats.unavailable_root_refusals);
                    total_racing_close_reclaims =
                        total_racing_close_reclaims.saturating_add(stats.racing_close_reclaims);
                    per_route.insert(path.clone(), stats);
                }
                CatalogResidencySnapshot {
                    policy: *residency,
                    route_count: routes.len(),
                    resident_routes,
                    dormant_routes,
                    active_routes,
                    peak_in_flight_opens: open_limiter.peak_in_flight(),
                    current_in_flight_opens: open_limiter.current_in_flight(),
                    total_cold_wakes,
                    total_warm_reuses,
                    total_coalesced_waiters,
                    total_opens,
                    total_evictions,
                    evicted_routes,
                    total_disposable_cache_resets,
                    total_cancelled_opens,
                    total_stale_routing_refusals,
                    total_unavailable_root_refusals,
                    total_racing_close_reclaims,
                    routes: per_route,
                }
            }
        }
    }

    pub(super) fn route_count(&self) -> usize {
        match self {
            Self::Single(_) => 1,
            Self::Routed { routes, .. } => routes.len(),
        }
    }

    pub(super) fn attach_wait_histogram(&self, histogram: Arc<WriterWaitHistogram>) {
        match self {
            Self::Single(profile) => profile.writers.attach_wait_histogram(histogram),
            Self::Routed { routes, .. } => {
                for profile in routes.values() {
                    profile
                        .writers
                        .attach_wait_histogram(Arc::clone(&histogram));
                }
            }
        }
    }

    pub(super) fn storage_roots(&self) -> Vec<PathBuf> {
        match self {
            Self::Single(profile) => vec![profile.config.storage_root.clone()],
            Self::Routed { routes, .. } => routes
                .values()
                .map(|profile| profile.config.storage_root.clone())
                .collect(),
        }
    }

    pub(super) fn warmup_targets(&self) -> Vec<crate::upload_visibility::warmup::WarmupTarget> {
        match self {
            Self::Single(profile) => vec![crate::upload_visibility::warmup::WarmupTarget {
                config: profile.config.clone(),
                lanes: Some(Arc::clone(&profile.nodes)),
                wire_limits: fgit_wire::WireLimits::default(),
            }],
            Self::Routed {
                routes, residency, ..
            } => {
                if residency.is_some() {
                    // Under explicit bounded residency, background warmup must
                    // never silently wake dormant routes behind the caller.
                    return Vec::new();
                }
                routes
                    .values()
                    .map(|profile| crate::upload_visibility::warmup::WarmupTarget {
                        config: profile.config.clone(),
                        lanes: Some(Arc::clone(&profile.nodes)),
                        wire_limits: fgit_wire::WireLimits::default(),
                    })
                    .collect()
            }
        }
    }

    pub(super) fn diff_against(&self, next: &Self) -> CatalogReloadDiff {
        let extract = |profiles: &Self| -> BTreeMap<
            String,
            (TenantId, RepositoryId, Option<RepositoryIncarnationId>),
        > {
            match profiles {
                Self::Single(profile) => {
                    let mut map = BTreeMap::new();
                    map.insert(
                        String::from_utf8_lossy(&profile.route).into_owned(),
                        (
                            profile.config.tenant_id,
                            profile.config.repository_id,
                            profile
                                .config
                                .resolution_input
                                .map(RepositoryResolutionInput::repository_incarnation_id),
                        ),
                    );
                    map
                }
                Self::Routed { routes, .. } => routes
                    .iter()
                    .map(|(path, profile)| {
                        (
                            path.clone(),
                            (
                                profile.config.tenant_id,
                                profile.config.repository_id,
                                profile
                                    .config
                                    .resolution_input
                                    .map(RepositoryResolutionInput::repository_incarnation_id),
                            ),
                        )
                    })
                    .collect(),
            }
        };
        let before = extract(self);
        let after = extract(next);
        diff_identity_maps(&before, &after)
    }

    pub(super) fn first(&self) -> &Profile {
        match self {
            Self::Single(profile) => profile,
            // Construction above rejects an empty catalog before publication.
            Self::Routed { routes, .. } => {
                routes.first_key_value().expect("validated HTTP catalog").1
            }
        }
    }

    pub(super) const fn http_limits(&self) -> HttpLimits {
        match self {
            Self::Single(profile) => profile.http,
            Self::Routed { ingress, .. } => *ingress,
        }
    }

    pub(super) fn select(&self, target: &str) -> Option<&Profile> {
        match self {
            Self::Single(profile) => Some(profile),
            Self::Routed {
                routes,
                eviction_tracker,
                ..
            } => {
                let path = repository_path(target)?;
                let profile = routes.get(path)?;
                if let Ok(mut tracker) = eviction_tracker.lock() {
                    tracker.touch_route(path);
                }
                Some(profile)
            }
        }
    }

    /// A stand-in for a well-formed repository path that is not in the catalog.
    ///
    /// It reads the catalog's identity store like a configured route, so while
    /// that store cannot be read an absent repository gives the same answer as a
    /// private one. The caller must refuse it as unauthorized after those checks.
    /// `None` without an identity store, or if the path cannot name a repository.
    pub(super) fn stand_in_for_absent(&self, target: &str) -> Option<Profile> {
        let Self::Routed {
            routes, ingress, ..
        } = self
        else {
            return None;
        };
        let path = repository_path(target)?;
        let mut profile = routes
            .values()
            .find(|profile| profile.config.identity_authority().is_some())?
            .clone();
        profile.config.repository_id = NO_REPOSITORY;
        profile.route = path.as_bytes().to_vec();
        profile.credentials = super::credentials::CredentialSource::CanonicalOnly;
        profile.http = *ingress;
        Some(profile)
    }

    pub(super) fn close(&self) -> Result<(), NodeRefusal> {
        match self {
            Self::Single(profile) => {
                let r1 = profile.nodes.close();
                let r2 = profile
                    .identity_nodes
                    .as_ref()
                    .map_or(Ok(()), |lanes| lanes.close());
                match (r1, r2) {
                    (Ok(()), Ok(())) => Ok(()),
                    (Err(err), Ok(())) | (Ok(()), Err(err)) => Err(err),
                    (Err(first), Err(second)) => {
                        super::log_cleanup(&second);
                        Err(first)
                    }
                }
            }
            Self::Routed { routes, .. } => {
                let mut first = None;
                for profile in routes.values() {
                    for result in [
                        profile.nodes.close(),
                        profile
                            .identity_nodes
                            .as_ref()
                            .map_or(Ok(()), |lanes| lanes.close()),
                    ] {
                        if let Err(error) = result {
                            if first.is_none() {
                                first = Some(error);
                            } else {
                                super::log_cleanup(&error);
                            }
                        }
                    }
                }
                first.map_or(Ok(()), Err)
            }
        }
    }
}

fn repository_path(target: &str) -> Option<&str> {
    let path = target.split('?').next()?;
    let unprefixed = path.strip_prefix('/')?;
    let tenant_end = unprefixed.find('/')? + 1;
    let repository_end = path[tenant_end + 1..]
        .find('/')
        .map_or(path.len(), |offset| tenant_end + 1 + offset);
    let route = &path[..repository_end];
    HttpRepositoryRoute::validate_path(route).ok()?;
    Some(route)
}

/// Operator-owned bounded residency policy and lifecycle callbacks for a shared
/// multi-repository Smart HTTP listener (`frankengit-t82l`).
pub struct CatalogResidencyControls<'a> {
    pub policy: CatalogResidencyPolicy,
    pub poll_reload: &'a dyn Fn() -> CatalogReloadRequest,
    pub on_drained: Option<&'a dyn Fn(&CatalogResidencySnapshot)>,
}

impl OneNode {
    /// Serve an explicit immutable catalog on one bounded loopback listener.
    /// Every route retains independent credentials, quotas, writer gates and
    /// cache domains. The global connection limit and common ingress deadline
    /// apply before route selection. All accepted work and pools drain on exit.
    pub fn serve_http_repositories_bounded(
        &self,
        listener: &TcpListener,
        limits: GitDaemonServerLimits,
        routes: Vec<HttpRepositoryRoute>,
        idle_timeout: Duration,
    ) -> Result<GitDaemonServerReceipt, NodeSmartHttpRefusal> {
        self.serve_smart_http_profiles_lifetime(
            listener,
            limits.max_in_flight(),
            Profiles::routed(routes, limits.max_in_flight())?,
            lifetime::Acceptance::Bounded {
                max_sessions: limits.max_sessions(),
                idle_timeout,
            },
            Controllers::default(),
        )
    }

    /// Serve the same catalog until a bounded owner callback requests stop.
    /// Stop retires acceptance; accepted writes still settle and may commit.
    /// No quota or credential state resets between requests or idle windows.
    pub fn serve_http_repositories_until_stopped(
        &self,
        listener: &TcpListener,
        max_in_flight: usize,
        routes: Vec<HttpRepositoryRoute>,
        should_stop: &dyn Fn() -> std::io::Result<bool>,
    ) -> Result<GitDaemonServerReceipt, NodeSmartHttpRefusal> {
        self.serve_smart_http_profiles_lifetime(
            listener,
            max_in_flight,
            Profiles::routed(routes, max_in_flight)?,
            lifetime::Acceptance::UntilStopped(should_stop),
            Controllers::default(),
        )
    }

    /// Serve an explicit repository catalog on a bounded loopback listener with
    /// serialized live catalog reload support.
    pub fn serve_http_repositories_bounded_with_reload(
        &self,
        listener: &TcpListener,
        limits: GitDaemonServerLimits,
        routes: Vec<HttpRepositoryRoute>,
        idle_timeout: Duration,
        poll_reload: &dyn Fn() -> CatalogReloadRequest,
    ) -> Result<GitDaemonServerReceipt, NodeSmartHttpRefusal> {
        self.serve_smart_http_profiles_lifetime(
            listener,
            limits.max_in_flight(),
            Profiles::routed(routes, limits.max_in_flight())?,
            lifetime::Acceptance::Bounded {
                max_sessions: limits.max_sessions(),
                idle_timeout,
            },
            Controllers {
                reload: Some(poll_reload),
                ..Controllers::default()
            },
        )
    }

    /// Serve an explicit repository catalog until stop with serialized live
    /// catalog reload support.
    ///
    /// Valid reloads swap atomically for subsequent connections while in-flight
    /// requests keep their captured route/incarnation until completion, after
    /// which retired route node pools close. Invalid reloads or reloads during
    /// shutdown are refused without disturbing the active catalog.
    pub fn serve_http_repositories_until_stopped_with_reload(
        &self,
        listener: &TcpListener,
        max_in_flight: usize,
        routes: Vec<HttpRepositoryRoute>,
        should_stop: &dyn Fn() -> std::io::Result<bool>,
        poll_reload: &dyn Fn() -> CatalogReloadRequest,
    ) -> Result<GitDaemonServerReceipt, NodeSmartHttpRefusal> {
        self.serve_smart_http_profiles_lifetime(
            listener,
            max_in_flight,
            Profiles::routed(routes, max_in_flight)?,
            lifetime::Acceptance::UntilStopped(should_stop),
            Controllers {
                reload: Some(poll_reload),
                ..Controllers::default()
            },
        )
    }

    /// Serve an explicit repository catalog on a bounded loopback listener with
    /// bounded per-repository idle eviction, coalesced cold wake, and live
    /// catalog reload (`frankengit-t82l`).
    pub fn serve_http_repositories_bounded_with_residency(
        &self,
        listener: &TcpListener,
        limits: GitDaemonServerLimits,
        routes: Vec<HttpRepositoryRoute>,
        idle_timeout: Duration,
        controls: CatalogResidencyControls<'_>,
    ) -> Result<GitDaemonServerReceipt, NodeSmartHttpRefusal> {
        self.serve_smart_http_profiles_lifetime(
            listener,
            limits.max_in_flight(),
            Profiles::routed_with_residency(routes, limits.max_in_flight(), Some(controls.policy))?,
            lifetime::Acceptance::Bounded {
                max_sessions: limits.max_sessions(),
                idle_timeout,
            },
            Controllers {
                reload: Some(controls.poll_reload),
                residency: Some(controls.policy),
                on_residency_drained: controls.on_drained,
                ..Controllers::default()
            },
        )
    }

    /// Serve an explicit repository catalog until stop with bounded
    /// per-repository idle eviction, coalesced cold wake, and live catalog
    /// reload (`frankengit-t82l`).
    pub fn serve_http_repositories_until_stopped_with_residency(
        &self,
        listener: &TcpListener,
        max_in_flight: usize,
        routes: Vec<HttpRepositoryRoute>,
        should_stop: &dyn Fn() -> std::io::Result<bool>,
        controls: CatalogResidencyControls<'_>,
    ) -> Result<GitDaemonServerReceipt, NodeSmartHttpRefusal> {
        self.serve_smart_http_profiles_lifetime(
            listener,
            max_in_flight,
            Profiles::routed_with_residency(routes, max_in_flight, Some(controls.policy))?,
            lifetime::Acceptance::UntilStopped(should_stop),
            Controllers {
                reload: Some(controls.poll_reload),
                residency: Some(controls.policy),
                on_residency_drained: controls.on_drained,
                ..Controllers::default()
            },
        )
    }
}

fn serve_catalog_on_standalone_runtime(
    listener: &TcpListener,
    max_in_flight: usize,
    profiles: Profiles,
    acceptance: lifetime::Acceptance<'_>,
    controllers: Controllers<'_>,
) -> Result<GitDaemonServerReceipt, NodeSmartHttpRefusal> {
    let first_cfg = &profiles.first().config;
    let runtime = fgit_runtime::RuntimeProfile::production(first_cfg.worker_threads.max(1))
        .with_budgets(first_cfg.runtime_budgets)
        .build()
        .map_err(|error| {
            super::io_error(
                "open Smart HTTP catalog runtime",
                std::io::Error::other(error.to_string()),
            )
        })?;
    let serving = super::serve_smart_http_profiles_on_runtime(
        &runtime,
        None,
        listener,
        max_in_flight,
        profiles,
        acceptance,
        controllers,
    );
    let joined = runtime.join_root(crate::SHUTDOWN_TIMEOUT);
    match (serving, joined) {
        (Ok(receipt), true) => Ok(receipt),
        (Err(error), true) => Err(error),
        (Ok(_), false) => Err(super::io_error(
            "drain Smart HTTP catalog runtime",
            std::io::Error::other("catalog runtime failed to quiesce cleanly"),
        )),
        (Err(error), false) => Err(super::io_error(
            "drain Smart HTTP catalog runtime after service failure",
            std::io::Error::other(format!("{error}; catalog runtime did not quiesce")),
        )),
    }
}

/// Serve a validated multi-repository HTTP catalog with bounded residency and
/// ZERO permanently resident anchor `OneNode` — every route, including route 0,
/// starts `Dormant`, wakes on demand, and evicts back to `Dormant`.
pub fn serve_http_catalog_bounded_with_residency(
    listener: &TcpListener,
    limits: GitDaemonServerLimits,
    routes: Vec<HttpRepositoryRoute>,
    idle_timeout: Duration,
    controls: CatalogResidencyControls<'_>,
) -> Result<GitDaemonServerReceipt, NodeSmartHttpRefusal> {
    let profiles =
        Profiles::routed_with_residency(routes, limits.max_in_flight(), Some(controls.policy))?;
    serve_catalog_on_standalone_runtime(
        listener,
        limits.max_in_flight(),
        profiles,
        lifetime::Acceptance::Bounded {
            max_sessions: limits.max_sessions(),
            idle_timeout,
        },
        Controllers {
            reload: Some(controls.poll_reload),
            residency: Some(controls.policy),
            on_residency_drained: controls.on_drained,
            ..Controllers::default()
        },
    )
}

/// Serve a validated multi-repository HTTP catalog until stop with bounded
/// residency and ZERO permanently resident anchor `OneNode` — every route,
/// including route 0, starts `Dormant`, wakes on demand, and evicts cleanly.
pub fn serve_http_catalog_until_stopped_with_residency(
    listener: &TcpListener,
    max_in_flight: usize,
    routes: Vec<HttpRepositoryRoute>,
    should_stop: &dyn Fn() -> std::io::Result<bool>,
    controls: CatalogResidencyControls<'_>,
) -> Result<GitDaemonServerReceipt, NodeSmartHttpRefusal> {
    let profiles = Profiles::routed_with_residency(routes, max_in_flight, Some(controls.policy))?;
    serve_catalog_on_standalone_runtime(
        listener,
        max_in_flight,
        profiles,
        lifetime::Acceptance::UntilStopped(should_stop),
        Controllers {
            reload: Some(controls.poll_reload),
            residency: Some(controls.policy),
            on_residency_drained: controls.on_drained,
            ..Controllers::default()
        },
    )
}

/// Serve a validated multi-repository HTTP catalog on a bounded loopback
/// listener with live reload and zero permanently resident anchor `OneNode`.
pub fn serve_http_catalog_bounded_with_reload(
    listener: &TcpListener,
    limits: GitDaemonServerLimits,
    routes: Vec<HttpRepositoryRoute>,
    idle_timeout: Duration,
    poll_reload: &dyn Fn() -> CatalogReloadRequest,
) -> Result<GitDaemonServerReceipt, NodeSmartHttpRefusal> {
    let profiles = Profiles::routed(routes, limits.max_in_flight())?;
    serve_catalog_on_standalone_runtime(
        listener,
        limits.max_in_flight(),
        profiles,
        lifetime::Acceptance::Bounded {
            max_sessions: limits.max_sessions(),
            idle_timeout,
        },
        Controllers {
            reload: Some(poll_reload),
            ..Controllers::default()
        },
    )
}

/// Serve a validated multi-repository HTTP catalog until stop with live reload
/// and zero permanently resident anchor `OneNode`.
pub fn serve_http_catalog_until_stopped_with_reload(
    listener: &TcpListener,
    max_in_flight: usize,
    routes: Vec<HttpRepositoryRoute>,
    should_stop: &dyn Fn() -> std::io::Result<bool>,
    poll_reload: &dyn Fn() -> CatalogReloadRequest,
) -> Result<GitDaemonServerReceipt, NodeSmartHttpRefusal> {
    let profiles = Profiles::routed(routes, max_in_flight)?;
    serve_catalog_on_standalone_runtime(
        listener,
        max_in_flight,
        profiles,
        lifetime::Acceptance::UntilStopped(should_stop),
        Controllers {
            reload: Some(poll_reload),
            ..Controllers::default()
        },
    )
}

/// Serve a validated multi-repository HTTP catalog until stop with live reload,
/// bounded signal drain, and immediate second-signal cancellation
/// (`frankengit-one-command-start-m19d3`).
pub fn serve_http_catalog_until_stopped_with_reload_and_drain(
    listener: &TcpListener,
    max_in_flight: usize,
    routes: Vec<HttpRepositoryRoute>,
    should_stop: &dyn Fn() -> std::io::Result<bool>,
    poll_reload: &dyn Fn() -> CatalogReloadRequest,
    drain: super::HttpDrainControls<'_>,
) -> Result<GitDaemonServerReceipt, NodeSmartHttpRefusal> {
    let profiles = Profiles::routed(routes, max_in_flight)?;
    serve_catalog_on_standalone_runtime(
        listener,
        max_in_flight,
        profiles,
        lifetime::Acceptance::UntilStopped(should_stop),
        Controllers {
            reload: Some(poll_reload),
            drain: Some(drain),
            ..Controllers::default()
        },
    )
}

/// Serve a validated multi-repository HTTP catalog until stop with bounded
/// residency, live reload, bounded signal drain, and immediate second-signal
/// cancellation (`frankengit-one-command-start-m19d3`).
pub fn serve_http_catalog_until_stopped_with_residency_and_drain(
    listener: &TcpListener,
    max_in_flight: usize,
    routes: Vec<HttpRepositoryRoute>,
    should_stop: &dyn Fn() -> std::io::Result<bool>,
    controls: CatalogResidencyControls<'_>,
    drain: super::HttpDrainControls<'_>,
) -> Result<GitDaemonServerReceipt, NodeSmartHttpRefusal> {
    let profiles = Profiles::routed_with_residency(routes, max_in_flight, Some(controls.policy))?;
    serve_catalog_on_standalone_runtime(
        listener,
        max_in_flight,
        profiles,
        lifetime::Acceptance::UntilStopped(should_stop),
        Controllers {
            reload: Some(controls.poll_reload),
            residency: Some(controls.policy),
            on_residency_drained: controls.on_drained,
            drain: Some(drain),
            ..Controllers::default()
        },
    )
}

#[cfg(test)]
mod tests;
