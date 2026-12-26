//! Bounded HTTP gateway with explicit, incarnation-bound repository routes.
//!
//! This is an explicit loopback capability profile, not organization/team IAM.
//! Operators grant principals independent Git, issue, PR and outcome scopes
//! through token credentials: Git routes take Bearer or Basic
//! token-as-password, the native APIs take Bearer only. A state-changing
//! request a browser reports as coming from another origin is refused before
//! any route runs. TLS terminates outside this listener; forwarded
//! headers never authenticate. Git RPCs stream to native machines; metadata
//! forms have a separate small envelope. Outcome queries never mutate state.

mod access;
mod accounts;
mod agent;
#[cfg(unix)]
mod artifacts;
mod browser;
mod canonical_tokens;
mod credentials;
pub use credentials::{HTTP_MFA_PROOF_HEADER, http_mfa_proof_payload, sign_http_mfa_proof};
mod default_branch;
mod discovery;
mod discussions;
mod events;
mod graph_views;
mod ingress;
mod issues;
#[cfg(unix)]
mod lfs;
mod lifetime;
mod maintenance;
mod metrics;
mod outcomes;
mod plane_channel;
mod protection;
mod pulls;
mod queues;
mod ref_field;
mod releases_attachments;
mod source;
#[cfg(target_os = "linux")]
mod workflow;
pub use source::{source_agent_context_json, source_index_json, source_retrieval_json};
mod routing;
pub use routing::{
    CatalogReloadDiff, CatalogReloadFailure, CatalogReloadRequest, CatalogResidencyControls,
    CatalogResidencyPolicy, CatalogResidencySnapshot, HttpRepositoryRoute, HttpRepositoryServices,
    MAX_HTTP_REPOSITORY_ROUTES, NodeLaneRefusal, RouteResidencyStats, diff_catalog_routes,
    idle_retention_per_route, serve_http_catalog_bounded_with_reload,
    serve_http_catalog_bounded_with_residency, serve_http_catalog_until_stopped_with_reload,
    serve_http_catalog_until_stopped_with_reload_and_drain,
    serve_http_catalog_until_stopped_with_residency,
    serve_http_catalog_until_stopped_with_residency_and_drain,
};
pub mod archive_encoders {
    pub use super::discussions::{
        encode_discussion_history_page_for_archive, encode_discussion_list_page_for_archive,
    };
    pub use super::issues::{
        ApiError, encode_issue_history_page_for_archive, encode_issue_list_page_for_archive,
        encode_milestone_history_page_for_archive, encode_milestone_list_page_for_archive,
    };
    pub use super::pulls::{
        encode_pull_comments_page_for_archive, encode_pull_list_page_for_archive,
        encode_pull_reviews_page_for_archive, encode_pull_show_page_for_archive,
    };
}

mod stock_receive;
pub mod trusted_proxy;
mod upload_liveness;
mod usage;

use std::io::{self, Read, Write};
use std::net::{IpAddr, Shutdown, SocketAddr, TcpListener, TcpStream};
use std::path::Path;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, RwLock};
use std::time::{Duration, Instant};

use fgit_authority::IdempotencyKey;
use fgit_types::PrincipalId;
use fgit_types::cell::CellState;
use fgit_wire::WireLimits;
use fgit_wire::smart_http::rpc::RpcError;
use fgit_wire::smart_http::{
    HttpError, HttpLimits, HttpVersion, Operation, RequestHead, Service, head, parse_head,
};

use super::NodeSmartHttpRefusal;
use crate::HttpTrustedOrigin;
use crate::node_lanes::NodeLanes;
use crate::{
    DeadlineTcpStream, GitDaemonServerLimits, GitDaemonServerReceipt, GitDaemonSessionDeadline,
    GitDaemonSessionTimeout, GitDaemonSessionWorkScaling, LoopbackReceiveSession,
    MAX_CONCURRENT_WRITERS, NodeConfig, NodeReceiveTransportRefusal, NodeRefusal, OneNode,
    PushQuota, WriterGate,
};
pub use credentials::LoadedHttpCredentialGrant;
use credentials::{Binding, CredentialFailure, CredentialSource};

// Offer Basic first so ordinary Git credential helpers can negotiate a token
// password. Both schemes authenticate through the SAME digest/grant lookup.
// This profile remains loopback-only; neither scheme replaces external TLS.
const AUTHENTICATION_CHALLENGES: &str = concat!(
    "WWW-Authenticate: Basic realm=\"frankengit\", charset=\"UTF-8\"\r\n",
    "WWW-Authenticate: Bearer realm=\"frankengit\"\r\n",
);

const IO_CHUNK: usize = 16 * 1024;
const MAX_IN_FLIGHT: usize = 16;
const MAX_SESSIONS: usize = 1_000_000;
const FRAMING_ALLOWANCE: u64 = 4 * 1024 * 1024;

// Review spans count byte records, including a nonempty final fragment.
// They do not normalize CRLF or require the selected bytes to be UTF-8.
fn byte_line_count(bytes: &[u8]) -> usize {
    if bytes.is_empty() {
        0
    } else {
        bytes.split_inclusive(|byte| *byte == b'\n').count()
    }
}

/// Local owners are configured before serving and never from request data.
#[cfg(target_os = "linux")]
type WorkflowDrainObserver<'a> =
    &'a dyn Fn(&crate::workflow_watch::WorkflowWatchReceipt) -> io::Result<()>;

/// Default maximum wait for running HTTP requests after a single
/// `SIGINT`/`SIGTERM` before cancelling them cleanly with no ref mutation
/// (`frankengit-one-command-start-m19d3`).
pub const DEFAULT_SIGNAL_DRAIN_GRACE: Duration = Duration::from_secs(5);

/// Bounded drain and immediate-stop controls for continuous HTTP listeners
/// (`frankengit-one-command-start-m19d3`).
///
/// When shutdown is initiated by `SIGINT`/`SIGTERM` while requests are active:
/// - the listener prints `"finishing running requests, press Ctrl-C again to stop now"`
///   to stderr;
/// - a second signal (`force_stop()` returning `true`) cancels remaining
///   requests immediately;
/// - if `signal_drain_grace` elapses after a signal stop, remaining requests
///   are cancelled cleanly so shutdown never stalls for the full transfer
///   timeout.
///
/// Stop-file shutdowns (`stopped_by_signal()` returning `false`) preserve full
/// natural-deadline request draining unless `force_stop()` becomes `true`.
#[derive(Clone, Copy)]
pub struct HttpDrainControls<'a> {
    pub force_stop: &'a dyn Fn() -> bool,
    pub stopped_by_signal: &'a dyn Fn() -> bool,
    pub signal_drain_grace: Duration,
}

#[derive(Default)]
struct Controllers<'a> {
    maintenance: Option<crate::index_maintenance::MaintenanceGroup>,
    on_ready: Option<&'a dyn Fn() -> io::Result<()>>,
    reload: Option<&'a dyn Fn() -> routing::CatalogReloadRequest>,
    residency: Option<routing::CatalogResidencyPolicy>,
    on_residency_drained: Option<&'a dyn Fn(&routing::CatalogResidencySnapshot)>,
    drain: Option<HttpDrainControls<'a>>,
    #[cfg(target_os = "linux")]
    workflow: Option<crate::workflow_watch::WorkflowWatchConfig>,
    #[cfg(target_os = "linux")]
    on_workflow_drained: Option<WorkflowDrainObserver<'a>>,
}

fn validate_controller_capacity(
    available: usize,
    controllers: usize,
) -> Result<(), NodeSmartHttpRefusal> {
    if controllers
        .checked_add(1)
        .is_none_or(|required| required > available)
    {
        return Err(invalid_configuration(
            "HTTP blocking pool must fit every index/workflow controller and one request worker",
        ));
    }
    Ok(())
}

#[cfg(test)]
#[test]
fn controller_capacity_reserves_a_request_slot_and_rejects_exhaustion() {
    assert!(validate_controller_capacity(0, 0).is_err());
    assert!(validate_controller_capacity(1, 0).is_ok());
    assert!(validate_controller_capacity(2, 1).is_ok());
    assert!(validate_controller_capacity(2, 2).is_err());
    assert!(validate_controller_capacity(3, 3).is_err());
    assert!(validate_controller_capacity(4, 3).is_ok());
    assert!(validate_controller_capacity(usize::MAX, usize::MAX).is_err());
}

// Deployment ceilings only; credentials and canonical policy remain separate.
#[derive(Clone, Copy)]
#[repr(u8)]
enum RepositoryHttpService {
    Receive = 1,
    Issues = 2,
    Outcomes = 4,
    Pulls = 8,
    Source = 16,
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
struct RepositoryHttpServices(u8);

impl RepositoryHttpServices {
    const NONE: Self = Self(0);

    const fn with(self, service: RepositoryHttpService, enabled: bool) -> Self {
        let mask = service as u8;
        Self(if enabled {
            self.0 | mask
        } else {
            self.0 & !mask
        })
    }

    const fn contains(self, service: RepositoryHttpService) -> bool {
        self.0 & service as u8 != 0
    }
}

#[derive(Clone)]
struct Profile {
    config: NodeConfig,
    route: Vec<u8>,
    credentials: CredentialSource,
    services: RepositoryHttpServices,
    #[cfg(unix)]
    lfs: Option<lfs::Service>,
    http: HttpLimits,
    maximum_response_bytes: u64,
    timeout: GitDaemonSessionTimeout,
    quota: Arc<PushQuota>,
    outcome_quota: Arc<PushQuota>,
    source_quota: Arc<PushQuota>,
    writers: Arc<WriterGate>,
    /// Opened nodes reused across this service's connections.
    nodes: Arc<NodeLanes>,
    /// Optional separate canonical identity/account authority pool
    /// (`frankengit-epic-zy8q.26`). When `None`, `nodes` itself is the
    /// canonical identity authority.
    identity_nodes: Option<Arc<NodeLanes>>,
}

impl Profile {
    fn identity_lanes(&self) -> &Arc<NodeLanes> {
        self.identity_nodes.as_ref().unwrap_or(&self.nodes)
    }
    const fn allow_receive(&self) -> bool {
        self.services.contains(RepositoryHttpService::Receive)
    }

    const fn allow_issues(&self) -> bool {
        self.services.contains(RepositoryHttpService::Issues)
    }

    const fn allow_outcomes(&self) -> bool {
        self.services.contains(RepositoryHttpService::Outcomes)
    }

    const fn allow_pulls(&self) -> bool {
        self.services.contains(RepositoryHttpService::Pulls)
    }

    const fn allow_source(&self) -> bool {
        self.services.contains(RepositoryHttpService::Source)
    }
}

struct PendingSession {
    finished: Arc<AtomicBool>,
    cancel: Arc<AtomicBool>,
    peer_stream: Option<TcpStream>,
    join: Box<dyn FnOnce()>,
}

// A panicking or never-submitted worker still settles its accepted connection.
// The flag is published only after the node is pooled or shut down and after
// bounded socket cleanup.
struct Completion {
    finished: Arc<AtomicBool>,
    completed: Arc<AtomicUsize>,
    refused: Arc<AtomicUsize>,
    success: bool,
}
impl Drop for Completion {
    fn drop(&mut self) {
        if self.success {
            self.completed.fetch_add(1, Ordering::Relaxed);
        } else {
            self.refused.fetch_add(1, Ordering::Relaxed);
        }
        self.finished.store(true, Ordering::Release);
    }
}

impl OneNode {
    /// Serve authenticated Smart HTTP on a loopback listener, then drain it.
    ///
    /// `credential_digest` is SHA-256 of an operator-provisioned 64-character
    /// lowercase hexadecimal bearer secret. It grants access ONLY to this
    /// repository incarnation and principal. On Git routes the same token can
    /// be supplied as a Basic password through an ordinary Git credential
    /// helper; native API routes accept it only as an explicit Bearer token,
    /// so a browser-cached Basic credential never reaches them. Basic
    /// usernames are nonempty UTF-8, at most 256 bytes, with no ASCII control
    /// characters; they never select a principal or grant additional scopes.
    /// Receive discovery and RPC are
    /// disabled unless `allow_receive` is explicitly true. Stock Git discovery
    /// selects an attempt-scoped URL carrying a stable retry key; its RPC still
    /// authenticates independently. Explicit `Idempotency-Key` clients retain
    /// their existing route and canonical outcome-recovery contract.
    ///
    /// This local capability profile does not implement organization/team IAM
    /// or TLS. Non-loopback listeners are refused. Forwarded identity headers
    /// never convey authority. HTTP connections are not reused. Native issue,
    /// PR and outcome endpoints remain disabled on this compatible entry point.
    ///
    /// RPC ingress is incremental: fixed-size read buffers feed the native
    /// machines directly. Receive-pack owns its bounded quarantine, not a
    /// second gateway body copy. Pack responses are streamed. At most 16
    /// connections run on the node's Asupersync blocking pool. Every accepted
    /// child is joined before return, including on accept/scheduling failure.
    ///
    /// Acceptance ends at the request limit or an idle window without active
    /// work. Completed requests start a fresh idle window for follow-up fetches.
    /// Refused transport counts never constitute evidence of non-commit.
    pub fn serve_smart_http_bounded(
        &self,
        listener: &TcpListener,
        server_limits: GitDaemonServerLimits,
        credential_digest: [u8; 32],
        principal: PrincipalId,
        allow_receive: bool,
        idle_timeout: Duration,
    ) -> Result<GitDaemonServerReceipt, NodeSmartHttpRefusal> {
        self.serve_smart_http_with_source_bounded(
            listener,
            server_limits,
            CredentialSource::Static {
                digest: credential_digest,
                principal,
            },
            RepositoryHttpServices::NONE
                .with(RepositoryHttpService::Receive, allow_receive)
                .with(RepositoryHttpService::Issues, false)
                .with(RepositoryHttpService::Outcomes, false)
                .with(RepositoryHttpService::Pulls, false)
                .with(RepositoryHttpService::Source, false),
            idle_timeout,
        )
    }

    /// Validate an operator credential table against this exact node before
    /// reporting listener readiness. This does not cache or activate a table.
    pub fn validate_smart_http_credentials_file(
        &self,
        path: &Path,
    ) -> Result<(), NodeSmartHttpRefusal> {
        self.smart_http_credentials_source(path)
            .validate()
            .map_err(credential_error)
    }

    /// Parse an operator credential table through the production
    /// `CredentialSource::File` loader and return every non-secret grant bound
    /// to this exact node (principal, scopes, ref-write ceiling, expiry).
    pub fn load_smart_http_credentials_file_grants(
        &self,
        path: &Path,
    ) -> Result<Vec<LoadedHttpCredentialGrant>, NodeSmartHttpRefusal> {
        self.smart_http_credentials_source(path)
            .load_file_grants()
            .map_err(credential_error)
    }

    /// Authenticate one HTTP `Authorization` header strictly against the
    /// operator credential table via `CredentialSource::File` at `now` seconds
    /// (without consulting live canonical token records).
    pub fn authenticate_smart_http_credentials_file_at(
        &self,
        path: &Path,
        authorization: Option<&str>,
        now: u64,
    ) -> Result<LoadedHttpCredentialGrant, NodeSmartHttpRefusal> {
        self.smart_http_credentials_source(path)
            .authenticate_file_token_at(authorization, now)
            .map_err(credential_error)
    }

    /// Validate explicitly enabled LFS custody before reporting readiness.
    ///
    /// The namespace comes from this already authenticated node, never from an
    /// HTTP path or caller-provided incarnation. Validation creates no objects.
    pub fn validate_smart_http_lfs_storage(&self) -> Result<(), NodeSmartHttpRefusal> {
        #[cfg(unix)]
        {
            self.smart_http_lfs_service().map(|_| ())
        }
        #[cfg(not(unix))]
        {
            if self.service_config.http_lfs_root().is_some() {
                return Err(invalid_configuration(
                    "the Git LFS artifact-fabric backend requires Unix",
                ));
            }
            Ok(())
        }
    }

    #[cfg(unix)]
    fn smart_http_lfs_service(&self) -> Result<Option<lfs::Service>, NodeSmartHttpRefusal> {
        self.service_config
            .http_lfs_root()
            .map(|root| {
                lfs::Service::open(
                    root,
                    self.tenant_id,
                    self.repository_id,
                    self.repository_incarnation_id(),
                )
                .map_err(|error| io_error("open Git LFS custody", io::Error::other(error)))
            })
            .transpose()
    }

    /// Serve multiple explicitly granted principals on the same bounded node.
    ///
    /// The private regular file starts with
    /// `frankengit-http-credentials-v1 <tenant> <repository> <incarnation>`.
    /// Each following line is `<sha256-of-token> <principal> <scopes>`. Git
    /// scopes are `read` and `receive`; metadata scopes are independent. This
    /// entry point leaves metadata endpoints disabled even if grants exist.
    /// IDs and digests are lowercase hex. At most 256 grants and 64 KiB are
    /// accepted. A header without rows revokes all credentials. `allow_receive`
    /// remains a mandatory ceiling for individually receive-enabled grants.
    ///
    /// The file is re-read for EVERY authentication. Replace it atomically to
    /// rotate tokens, change scopes, or revoke access without restarting.
    /// Missing/malformed/foreign-incarnation files fail closed without cached
    /// grants. Already authenticated requests retain their bounded grant; this
    /// is not instant revocation of in-flight publication or a canonical IAM
    /// service. Receive scope permits push discovery but does not imply fetch.
    pub fn serve_smart_http_with_credentials_file_bounded(
        &self,
        listener: &TcpListener,
        server_limits: GitDaemonServerLimits,
        credentials_file: &Path,
        allow_receive: bool,
        idle_timeout: Duration,
    ) -> Result<GitDaemonServerReceipt, NodeSmartHttpRefusal> {
        self.serve_smart_http_with_source_bounded(
            listener,
            server_limits,
            self.smart_http_credentials_source(credentials_file),
            RepositoryHttpServices::NONE
                .with(RepositoryHttpService::Receive, allow_receive)
                .with(RepositoryHttpService::Issues, false)
                .with(RepositoryHttpService::Outcomes, false)
                .with(RepositoryHttpService::Pulls, false)
                .with(RepositoryHttpService::Source, false),
            idle_timeout,
        )
    }

    /// Explicitly enable the native issue API alongside the Git endpoints.
    ///
    /// GET `{repository-route}/api/v1/issues` lists head-pinned issue state;
    /// GET `.../issues/{number}` pages its exact event/comment history.
    /// POST `.../issues/{number}/{open|edit|close|reopen|comment}` accepts a
    /// bounded URL-encoded form with an explicit expected_version and an
    /// Idempotency-Key header. Replies are JSON. The principal comes only
    /// from this repository-incarnation-bound credential table.
    ///
    /// `issues-read` and `issues-write` are explicit independent grants; neither
    /// Git permission grants either, and issue write does not imply issue read.
    /// Git pushes still require allow_receive. This is repository-wide issue
    /// access, not per-issue ACLs, account administration, or TLS. Outcome and
    /// PR queries remain disabled on this backward-compatible entry point.
    pub fn serve_git_and_issue_http_with_credentials_file_bounded(
        &self,
        listener: &TcpListener,
        server_limits: GitDaemonServerLimits,
        credentials_file: &Path,
        allow_receive: bool,
        idle_timeout: Duration,
    ) -> Result<GitDaemonServerReceipt, NodeSmartHttpRefusal> {
        self.serve_smart_http_with_source_bounded(
            listener,
            server_limits,
            self.smart_http_credentials_source(credentials_file),
            RepositoryHttpServices::NONE
                .with(RepositoryHttpService::Receive, allow_receive)
                .with(RepositoryHttpService::Issues, true)
                .with(RepositoryHttpService::Outcomes, false)
                .with(RepositoryHttpService::Pulls, false)
                .with(RepositoryHttpService::Source, false),
            idle_timeout,
        )
    }

    /// Select independent Git-write, issue, and read-only recovery endpoints.
    ///
    /// Outcome lookup is a bodyless POST to `.../api/v1/outcomes` with the
    /// ORIGINAL Idempotency-Key. A non-atomic receive command is selected by
    /// `.../api/v1/outcomes/receive/{zero-based-wire-index}`. Only an explicit
    /// `outcomes-read` grant permits either query, and only in that grant's
    /// principal namespace. This does not reveal another principal's results.
    ///
    /// Recovery uses a separate per-principal quota and requires no mutation
    /// permission. A read never re-seals or resubmits work, and nonterminal
    /// observations never prove non-commit. Existing entry points do not
    /// enable these endpoints implicitly. All listener/drain bounds still apply.
    /// PR endpoints remain disabled on this backward-compatible entry point.
    pub fn serve_repository_http_with_credentials_file_bounded(
        &self,
        listener: &TcpListener,
        server_limits: GitDaemonServerLimits,
        credentials_file: &Path,
        allow_receive: bool,
        allow_issues: bool,
        allow_outcomes: bool,
        idle_timeout: Duration,
    ) -> Result<GitDaemonServerReceipt, NodeSmartHttpRefusal> {
        self.serve_smart_http_with_source_bounded(
            listener,
            server_limits,
            self.smart_http_credentials_source(credentials_file),
            RepositoryHttpServices::NONE
                .with(RepositoryHttpService::Receive, allow_receive)
                .with(RepositoryHttpService::Issues, allow_issues)
                .with(RepositoryHttpService::Outcomes, allow_outcomes)
                .with(RepositoryHttpService::Pulls, false)
                .with(RepositoryHttpService::Source, false),
            idle_timeout,
        )
    }

    /// Explicitly enable same-repository native PR metadata alongside selected
    /// existing services. PR list/show use `pulls-read`; open/update/close use
    /// `pulls-write`. Neither grants Git, issue, recovery, review or merge rights.
    ///
    /// Requests carry complete explicit data, native object format, expected
    /// aggregate version and client Idempotency-Key. The node's existing sealed
    /// admission publishes the PR event and outbox obligation together, without
    /// changing any Git ref. Reads use retained snapshots and current hidden-ref
    /// policy. This local operator profile is not per-PR ACLs or hosted IAM.
    pub fn serve_repository_http_with_pull_requests_bounded(
        &self,
        listener: &TcpListener,
        server_limits: GitDaemonServerLimits,
        credentials_file: &Path,
        allow_receive: bool,
        allow_issues: bool,
        allow_outcomes: bool,
        idle_timeout: Duration,
    ) -> Result<GitDaemonServerReceipt, NodeSmartHttpRefusal> {
        self.serve_smart_http_with_source_bounded(
            listener,
            server_limits,
            self.smart_http_credentials_source(credentials_file),
            RepositoryHttpServices::NONE
                .with(RepositoryHttpService::Receive, allow_receive)
                .with(RepositoryHttpService::Issues, allow_issues)
                .with(RepositoryHttpService::Outcomes, allow_outcomes)
                .with(RepositoryHttpService::Pulls, true)
                .with(RepositoryHttpService::Source, false),
            idle_timeout,
        )
    }

    /// Enable source browsing, search, patch preparation and candidate inspection
    /// for read-scoped credentials. Applying a single-parent candidate additionally
    /// requires `allow_receive` and the token's independent receive grant; it uses
    /// native sealed admission and cannot turn a read grant into write authority.
    /// Current canonical hidden refs apply. Paths never select host files or
    /// arbitrary admitted objects. Reads have their own principal quota; source
    /// publication shares mutation quota. Older entrypoints keep source disabled.
    pub fn serve_repository_http_with_source_bounded(
        &self,
        listener: &TcpListener,
        server_limits: GitDaemonServerLimits,
        credentials_file: &Path,
        services: HttpRepositoryServices,
        idle_timeout: Duration,
    ) -> Result<GitDaemonServerReceipt, NodeSmartHttpRefusal> {
        self.serve_smart_http_with_source_bounded(
            listener,
            server_limits,
            self.smart_http_credentials_source(credentials_file),
            RepositoryHttpServices::from(services).with(RepositoryHttpService::Source, true),
            idle_timeout,
        )
    }

    /// Serve Smart HTTP and repository APIs authenticating purely against
    /// live canonical `fg_pat_` tokens (and canonical agent credentials) in
    /// the repository's authenticated authority state, with no credential file.
    pub fn serve_repository_http_with_canonical_credentials_bounded(
        &self,
        listener: &TcpListener,
        server_limits: GitDaemonServerLimits,
        services: HttpRepositoryServices,
        idle_timeout: Duration,
    ) -> Result<GitDaemonServerReceipt, NodeSmartHttpRefusal> {
        self.serve_smart_http_with_source_bounded(
            listener,
            server_limits,
            CredentialSource::CanonicalOnly,
            RepositoryHttpServices::from(services),
            idle_timeout,
        )
    }

    fn smart_http_credentials_source(&self, path: &Path) -> CredentialSource {
        CredentialSource::File {
            path: path.to_path_buf(),
            binding: Binding {
                tenant: self.tenant_id,
                repository: self.repository_id,
                incarnation: self.repository_incarnation_id(),
            },
        }
    }

    fn serve_smart_http_with_source_bounded(
        &self,
        listener: &TcpListener,
        server_limits: GitDaemonServerLimits,
        credentials: CredentialSource,
        services: RepositoryHttpServices,
        idle_timeout: Duration,
    ) -> Result<GitDaemonServerReceipt, NodeSmartHttpRefusal> {
        self.serve_smart_http_with_source_lifetime(
            listener,
            server_limits.max_in_flight(),
            credentials,
            services,
            lifetime::Acceptance::Bounded {
                max_sessions: server_limits.max_sessions(),
                idle_timeout,
            },
            Controllers::default(),
        )
    }

    fn serve_smart_http_with_source_lifetime(
        &self,
        listener: &TcpListener,
        max_in_flight: usize,
        credentials: CredentialSource,
        services: RepositoryHttpServices,
        acceptance: lifetime::Acceptance<'_>,
        controllers: Controllers<'_>,
    ) -> Result<GitDaemonServerReceipt, NodeSmartHttpRefusal> {
        let address = listener
            .local_addr()
            .map_err(|source| io_error("inspect HTTP listener", source))?;
        if let Some(trusted_proxy) = self.service_config.http_trusted_proxy() {
            trusted_proxy
                .check_bound_address(address)
                .map_err(|error| {
                    io_error(
                        "configure Smart HTTP service",
                        io::Error::new(io::ErrorKind::InvalidInput, error),
                    )
                })?;
        } else if !address.ip().is_loopback() {
            return Err(invalid_configuration(
                "Smart HTTP requires a loopback listener",
            ));
        }
        if let Some(plane_cfg) = self.service_config.plane_channel() {
            if !address.ip().is_loopback() {
                return Err(invalid_configuration(
                    "signed plane channel requires a loopback listener",
                ));
            }
            crate::plane_channel::PlaneKeyRing::load_file(
                &plane_cfg.keys_file,
                self.tenant_id,
                self.repository_id,
            )
            .map_err(|detail| {
                io_error(
                    "configure Smart HTTP plane channel",
                    io::Error::new(io::ErrorKind::InvalidInput, detail),
                )
            })?;
        }
        if self.cell_state() != CellState::Serving {
            return Err(invalid_configuration(
                "bring the HTTP node into service before listening",
            ));
        }
        if !(1..=MAX_IN_FLIGHT).contains(&max_in_flight) || !acceptance.valid() {
            return Err(invalid_configuration(
                "invalid bounded Smart HTTP service limits",
            ));
        }
        let profile = self.smart_http_profile(credentials, services, max_in_flight)?;
        self.serve_smart_http_profiles_lifetime(
            listener,
            max_in_flight,
            routing::Profiles::single(profile),
            acceptance,
            controllers,
        )
    }

    fn smart_http_profile(
        &self,
        credentials: CredentialSource,
        services: RepositoryHttpServices,
        idle_capacity: usize,
    ) -> Result<Profile, NodeSmartHttpRefusal> {
        credentials.validate().map_err(credential_error)?;
        self.validate_smart_http_lfs_storage()?;
        #[cfg(unix)]
        if self.service_config.workflow_artifact_root().is_some() {
            self.validate_workflow_artifact_storage().map_err(|error| {
                io_error("open workflow artifact custody", io::Error::other(error))
            })?;
        }
        #[cfg(not(unix))]
        if self.service_config.workflow_artifact_root().is_some() {
            return Err(invalid_configuration(
                "workflow artifact custody requires Unix",
            ));
        }
        #[cfg(unix)]
        let lfs = self.smart_http_lfs_service()?;
        let maximum_git_body =
            u64::try_from(self.git_daemon_receive_limits.pack.max_input_bytes)
                .map_err(|_| invalid_configuration("HTTP input envelope is not representable"))?;
        // Git pack ceilings and the independently enabled LFS profile are
        // separate. Each service still applies its own tighter body limit.
        #[cfg(unix)]
        let maximum_body = if self.service_config.http_lfs_root().is_some() {
            maximum_git_body.max(fgit_object_fabric::artifact::storage::lfs::MAX_OBJECT_BYTES)
        } else {
            maximum_git_body
        }
        .max(self.service_config.forge_custody_max_bytes());
        #[cfg(not(unix))]
        let maximum_body = maximum_git_body.max(self.service_config.forge_custody_max_bytes());
        let maximum_wire = maximum_body
            .checked_add(FRAMING_ALLOWANCE)
            .ok_or_else(|| invalid_configuration("HTTP wire envelope overflow"))?;
        let maximum_response_bytes =
            u64::try_from(self.selected_pack_limits.max_total_expanded_bytes)
                .ok()
                .and_then(|n| n.checked_mul(2))
                .and_then(|n| n.checked_add(FRAMING_ALLOWANCE))
                .ok_or_else(|| invalid_configuration("HTTP response envelope overflow"))?
                .max(
                    self.service_config
                        .forge_custody_max_bytes()
                        .saturating_add(FRAMING_ALLOWANCE),
                );
        let http = HttpLimits {
            max_body_bytes: maximum_body,
            max_body_wire_bytes: maximum_wire,
            ..HttpLimits::default()
        };
        http.validate()?;
        let config = self
            .service_config
            .clone()
            .with_expected_repository_incarnation(self.repository_incarnation_id());
        let identity_nodes = config.identity_authority().map(|identity_cfg| {
            let mut id_node_cfg = identity_cfg.to_node_config();
            if let Some(cap_cfg) = config.capacity_quota() {
                id_node_cfg = id_node_cfg.with_capacity_quota(cap_cfg.clone());
            }
            Arc::new(NodeLanes::new(
                id_node_cfg,
                idle_capacity,
                "Smart HTTP Identity",
            ))
        });
        Ok(Profile {
            nodes: Arc::new(NodeLanes::new(config.clone(), idle_capacity, "Smart HTTP")),
            identity_nodes,
            config,
            route: self.git_daemon_repository_path().as_bytes().to_vec(),
            credentials,
            services,
            #[cfg(unix)]
            lfs,
            http,
            maximum_response_bytes,
            timeout: self.git_daemon_session_timeout,
            quota: Arc::new(PushQuota::default()),
            outcome_quota: Arc::new(PushQuota::default()),
            source_quota: Arc::new(PushQuota::source_read_default()),
            writers: Arc::new(WriterGate::new(MAX_CONCURRENT_WRITERS)),
        })
    }

    fn serve_smart_http_profiles_lifetime(
        &self,
        listener: &TcpListener,
        max_in_flight: usize,
        profiles: routing::Profiles,
        acceptance: lifetime::Acceptance<'_>,
        controllers: Controllers<'_>,
    ) -> Result<GitDaemonServerReceipt, NodeSmartHttpRefusal> {
        serve_smart_http_profiles_on_runtime(
            &self.runtime,
            Some(self),
            listener,
            max_in_flight,
            profiles,
            acceptance,
            controllers,
        )
    }
}

fn serve_smart_http_profiles_on_runtime(
    runtime: &fgit_runtime::NodeRuntime,
    anchor: Option<&OneNode>,
    listener: &TcpListener,
    max_in_flight: usize,
    profiles: routing::Profiles,
    acceptance: lifetime::Acceptance<'_>,
    controllers: Controllers<'_>,
) -> Result<GitDaemonServerReceipt, NodeSmartHttpRefusal> {
    let address = listener
        .local_addr()
        .map_err(|source| io_error("inspect HTTP listener", source))?;
    let trusted_proxy = profiles.first().config.http_trusted_proxy().cloned();
    if let Some(tp) = &trusted_proxy {
        tp.check_bound_address(address).map_err(|error| {
            io_error(
                "configure Smart HTTP service",
                io::Error::new(io::ErrorKind::InvalidInput, error),
            )
        })?;
        tp.emit_startup_log(address);
    } else if !address.ip().is_loopback() {
        return Err(invalid_configuration(
            "Smart HTTP requires a loopback listener",
        ));
    }
    #[cfg(unix)]
    ingress::lengthen_listen_queue(listener)
        .map_err(|source| io_error("lengthen the queue of the HTTP listener", source))?;
    let plane_check = anchor.map_or_else(
        || {
            let first_cfg = &profiles.first().config;
            (
                first_cfg.plane_channel(),
                first_cfg.tenant_id,
                first_cfg.repository_id,
            )
        },
        |node| {
            (
                node.service_config.plane_channel(),
                node.tenant_id,
                node.repository_id,
            )
        },
    );
    if let (Some(plane_cfg), tenant_id, repository_id) = plane_check {
        if !address.ip().is_loopback() {
            return Err(invalid_configuration(
                "signed plane channel requires a loopback listener",
            ));
        }
        crate::plane_channel::PlaneKeyRing::load_file(
            &plane_cfg.keys_file,
            tenant_id,
            repository_id,
        )
        .map_err(|detail| {
            io_error(
                "configure Smart HTTP plane channel",
                io::Error::new(io::ErrorKind::InvalidInput, detail),
            )
        })?;
    }
    if let Some(node) = anchor
        && node.cell_state() != CellState::Serving
    {
        return Err(invalid_configuration(
            "bring the HTTP node into service before listening",
        ));
    }
    if !(1..=MAX_IN_FLIGHT).contains(&max_in_flight) || !acceptance.valid() {
        return Err(invalid_configuration(
            "invalid bounded Smart HTTP service limits",
        ));
    }
    let controller_count = controllers
        .maintenance
        .as_ref()
        .map_or(0, |group| group.configs().len());
    #[cfg(target_os = "linux")]
    let controller_count = controller_count + usize::from(controllers.workflow.is_some());
    if anchor.is_none() && controller_count > 0 {
        return Err(invalid_configuration(
            "catalog-only HTTP listener cannot host single-node background controllers",
        ));
    }
    validate_controller_capacity(runtime.identity().blocking_max_threads, controller_count)?;
    #[cfg(target_os = "linux")]
    if controllers.workflow.is_some() && controllers.on_workflow_drained.is_none() {
        return Err(invalid_configuration(
            "workflow service requires a terminal observation callback",
        ));
    }
    let mut profiles = Arc::new(profiles);
    let metrics_registry = Arc::new(metrics::MetricsRegistry::new());
    profiles.attach_wait_histogram(metrics_registry.writer_wait_histogram());
    let shared_profiles = Arc::new(RwLock::new(Arc::clone(&profiles)));
    let shared_roots = Arc::new(RwLock::new(profiles.storage_roots()));
    let mut retired_profiles: Vec<Arc<routing::Profiles>> = Vec::new();
    let mut reload_generation: u64 = 0;
    let metrics_config = profiles.first().config.http_metrics().clone();
    let mut metrics_listener = if let Some(listen_addr) = metrics_config.listen_address {
        let started = metrics::MetricsListener::start(
            listen_addr,
            Arc::clone(&shared_profiles),
            Arc::clone(&metrics_registry),
        )
        .map_err(|source| io_error("bind Smart HTTP metrics listener", source))?;
        let bound = started.local_addr();
        if let Some(slot) = &metrics_config.bound_address {
            *slot
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(bound);
        }
        eprintln!(
            "{{\"type\":\"smart_http_metrics_listening\",\"schema_version\":1,\"address\":\"{bound}\",\"url\":\"http://{bound}/metrics\"}}"
        );
        Some(started)
    } else {
        None
    };
    let mut metrics_sampler = metrics::MetricsSampler::start(
        Arc::clone(&metrics_registry),
        Arc::clone(&shared_roots),
        metrics_config,
    );
    listener
        .set_nonblocking(true)
        .map_err(|source| io_error("configure HTTP listener", source))?;
    let mut failure = None;
    let should_stop = match &acceptance {
        lifetime::Acceptance::UntilStopped(stop) => Some(*stop),
        lifetime::Acceptance::Bounded { .. } => None,
    };
    let (mut maintenance, maintenance_stopped) = match (anchor, controllers.maintenance) {
        (Some(node), Some(config)) => match maintenance::Worker::start(node, config, should_stop) {
            Ok(worker) => {
                let stopped = worker.is_none();
                (worker, stopped)
            }
            Err(error) => {
                failure = Some(error);
                (None, false)
            }
        },
        _ => (None, false),
    };
    if let Some(worker) = &maintenance {
        metrics_registry.observe_index_maintenance(worker.status());
    }
    #[cfg(target_os = "linux")]
    let on_workflow_drained = controllers.on_workflow_drained;
    #[cfg(target_os = "linux")]
    let (mut workflow, mut startup_stopped) = if failure.is_none() && !maintenance_stopped {
        match (anchor, controllers.workflow, on_workflow_drained) {
            (Some(node), Some(config), Some(observe)) => {
                match workflow::Worker::start(node, config, observe, should_stop) {
                    Ok(worker) => {
                        let stopped = worker.is_none();
                        (worker, stopped)
                    }
                    Err(error) => {
                        failure = Some(error);
                        (None, false)
                    }
                }
            }
            _ => (None, false),
        }
    } else {
        (None, maintenance_stopped)
    };
    #[cfg(target_os = "linux")]
    if let Some(worker) = &workflow {
        metrics_registry.observe_workflow_service(worker.status());
    }
    #[cfg(not(target_os = "linux"))]
    let mut startup_stopped = maintenance_stopped;
    let completed = Arc::new(AtomicUsize::new(0));
    let refused = Arc::new(AtomicUsize::new(0));
    let mut pending: Vec<PendingSession> = Vec::new();
    let mut pending_evictions: Vec<PendingSession> = Vec::new();
    let mut accepted = 0;
    let mut last_activity = Instant::now();
    if failure.is_none() && !startup_stopped {
        match maintenance::startup_stop(should_stop) {
            Ok(stopped) => startup_stopped = stopped,
            Err(error) => failure = Some(io_error("poll HTTP stop before readiness", error)),
        }
    }
    if failure.is_none() && !startup_stopped {
        failure = controllers.on_ready.and_then(|ready| {
            std::panic::catch_unwind(std::panic::AssertUnwindSafe(ready))
                .unwrap_or_else(|_| Err(io::Error::other("HTTP readiness callback panicked")))
                .err()
                .map(|error| io_error("report Smart HTTP readiness", error))
        });
    }
    if failure.is_none() && !startup_stopped {
        match maintenance::startup_stop(should_stop) {
            Ok(stopped) => startup_stopped = stopped,
            Err(error) => failure = Some(io_error("poll HTTP stop before activation", error)),
        }
    }
    if failure.is_none()
        && !startup_stopped
        && let Some(worker) = &mut maintenance
    {
        failure = worker.activate().err();
    }
    let mut warmup = crate::upload_visibility::warmup::ProjectionWarmupController::new(
        profiles.warmup_targets(),
    );
    #[cfg(target_os = "linux")]
    if failure.is_none()
        && !startup_stopped
        && let Some(worker) = &mut workflow
    {
        failure = worker.activate().err();
    }
    if failure.is_none() && !startup_stopped {
        warmup.activate(runtime);
    }
    const IDLE_ACCEPT_POLL_MIN: Duration = Duration::from_millis(1);
    const IDLE_ACCEPT_POLL_MAX: Duration = Duration::from_millis(20);
    const ACCEPT_BURST_PER_TICK: usize = 16;
    const TRANSIENT_ACCEPT_BACKOFF_MIN: Duration = Duration::from_millis(5);
    const TRANSIENT_ACCEPT_BACKOFF_MAX: Duration = Duration::from_millis(100);
    let ingress_policy = profiles.first().config.http_ingress_policy();
    let mut pre_head = ingress::PreHeadPool::new(ingress_policy);
    let auth_limiter = Arc::new(ingress::AuthFailureLimiter::new(
        ingress_policy.auth_failure_max_per_window(),
        ingress_policy.auth_failure_window(),
    ));
    let mut idle_accept_poll = IDLE_ACCEPT_POLL_MIN;
    let mut accept_backoff = TRANSIENT_ACCEPT_BACKOFF_MIN;
    let mut last_eviction_sweep = Instant::now();
    let mut accepting = true;
    while failure.is_none() && !startup_stopped {
        warmup.poll(runtime);
        let mut ev_idx = 0;
        while ev_idx < pending_evictions.len() {
            if pending_evictions[ev_idx].finished.load(Ordering::Acquire) {
                (pending_evictions.swap_remove(ev_idx).join)();
            } else {
                ev_idx += 1;
            }
        }
        if controllers.residency.is_some()
            && last_eviction_sweep.elapsed() >= Duration::from_millis(25)
        {
            let batches = profiles.begin_evict_idle_routes();
            if !batches.is_empty() {
                let ev_finished = Arc::new(AtomicBool::new(false));
                let ev_done = Arc::clone(&ev_finished);
                match runtime.submit_blocking(move || {
                    for batch in batches {
                        let _ = batch.finish();
                    }
                    ev_done.store(true, Ordering::Release);
                }) {
                    Ok(task) => pending_evictions.push(PendingSession {
                        finished: ev_finished,
                        cancel: Arc::new(AtomicBool::new(false)),
                        peer_stream: None,
                        join: Box::new(move || {
                            task.wait();
                        }),
                    }),
                    Err(_) => {
                        // Runtime blocking queue saturated: the closure owns
                        // `batches`, whose Drop finishes eviction cleanly.
                    }
                }
            }
            last_eviction_sweep = Instant::now();
        }
        let mut index = 0;
        while index < pending.len() {
            if pending[index].finished.load(Ordering::Acquire) {
                (pending.swap_remove(index).join)();
                last_activity = Instant::now();
                idle_accept_poll = IDLE_ACCEPT_POLL_MIN;
            } else {
                index += 1;
            }
        }
        sweep_retired_profiles(&mut retired_profiles);
        // Check lifetime control even while all connection slots are full.
        // A stop retires acceptance without abandoning any accepted child.
        // Stop/error retires acceptance, not the responsibility for any
        // accepted request. The common epilogue joins every child.
        if accepting {
            match acceptance.keep_accepting(
                accepted,
                pending.len() + pre_head.total_len(),
                last_activity.elapsed(),
            ) {
                Ok(true) => {}
                Ok(false) => {
                    if let Some(poll_reload) = controllers.reload {
                        let started = Instant::now();
                        if !matches!(poll_reload(), routing::CatalogReloadRequest::None) {
                            emit_catalog_reload_refused(
                                reload_generation,
                                profiles.route_count(),
                                pending.len(),
                                routing::CatalogReloadFailure::ShuttingDown,
                                started.elapsed(),
                            );
                        }
                    }
                    accepting = false;
                    if matches!(acceptance, lifetime::Acceptance::UntilStopped(_)) {
                        let closed_waiting = pre_head.close_waiting();
                        if closed_waiting != 0 {
                            refused.fetch_add(closed_waiting, Ordering::Relaxed);
                            metrics_registry.record_pre_request_refusals(closed_waiting as u64);
                        }
                        let closed_ready = pre_head.close_ready();
                        if closed_ready != 0 {
                            refused.fetch_add(closed_ready, Ordering::Relaxed);
                        }
                        break;
                    }
                    if pre_head.is_empty() {
                        break;
                    }
                }
                Err(error) => {
                    failure = Some(io_error("poll HTTP service stop", error));
                    let closed_waiting = pre_head.close_waiting();
                    if closed_waiting != 0 {
                        refused.fetch_add(closed_waiting, Ordering::Relaxed);
                        metrics_registry.record_pre_request_refusals(closed_waiting as u64);
                    }
                    let closed_ready = pre_head.close_ready();
                    if closed_ready != 0 {
                        refused.fetch_add(closed_ready, Ordering::Relaxed);
                    }
                    break;
                }
            }
        } else if pre_head.is_empty() {
            break;
        } else if let lifetime::Acceptance::Bounded { idle_timeout, .. } = acceptance
            && pending.is_empty()
            && pre_head.ready_len() == 0
            && last_activity.elapsed() >= idle_timeout
        {
            let closed_waiting = pre_head.close_waiting();
            if closed_waiting != 0 {
                refused.fetch_add(closed_waiting, Ordering::Relaxed);
                metrics_registry.record_pre_request_refusals(closed_waiting as u64);
            }
            break;
        }
        // Reloads run strictly serialized on the single accept-loop thread.
        if accepting && let Some(poll_reload) = controllers.reload {
            let reload_started = Instant::now();
            match poll_reload() {
                routing::CatalogReloadRequest::None => {}
                routing::CatalogReloadRequest::Requested(Ok(new_routes)) => {
                    match acceptance.keep_accepting(
                        accepted,
                        pending.len(),
                        last_activity.elapsed(),
                    ) {
                        Ok(false) => {
                            emit_catalog_reload_refused(
                                reload_generation,
                                profiles.route_count(),
                                pending.len(),
                                routing::CatalogReloadFailure::ShuttingDown,
                                reload_started.elapsed(),
                            );
                            break;
                        }
                        Err(error) => {
                            emit_catalog_reload_refused(
                                reload_generation,
                                profiles.route_count(),
                                pending.len(),
                                routing::CatalogReloadFailure::ShuttingDown,
                                reload_started.elapsed(),
                            );
                            failure = Some(io_error("poll HTTP service stop", error));
                            break;
                        }
                        Ok(true) => {}
                    }
                    let carried_watermarks = profiles.extract_watermarks();
                    match routing::Profiles::routed_with_residency_and_watermarks(
                        new_routes,
                        max_in_flight,
                        controllers.residency,
                        &carried_watermarks,
                    ) {
                        Ok(new_profiles_val) => {
                            new_profiles_val
                                .attach_wait_histogram(metrics_registry.writer_wait_histogram());
                            let new_roots = new_profiles_val.storage_roots();
                            let diff = profiles.diff_against(&new_profiles_val);
                            let new_arc = Arc::new(new_profiles_val);
                            let old_arc = std::mem::replace(&mut profiles, Arc::clone(&new_arc));
                            *shared_profiles
                                .write()
                                .unwrap_or_else(std::sync::PoisonError::into_inner) = new_arc;
                            *shared_roots
                                .write()
                                .unwrap_or_else(std::sync::PoisonError::into_inner) = new_roots;
                            retired_profiles.push(old_arc);
                            sweep_retired_profiles(&mut retired_profiles);
                            reload_generation = reload_generation.saturating_add(1);
                            warmup.update_targets(profiles.warmup_targets(), runtime);
                            emit_catalog_reloaded(
                                reload_generation,
                                diff,
                                pending.len(),
                                reload_started.elapsed(),
                            );
                        }
                        Err(_) => {
                            emit_catalog_reload_refused(
                                reload_generation,
                                profiles.route_count(),
                                pending.len(),
                                routing::CatalogReloadFailure::CatalogValidationFailed,
                                reload_started.elapsed(),
                            );
                        }
                    }
                }
                routing::CatalogReloadRequest::Requested(Err(cause)) => {
                    emit_catalog_reload_refused(
                        reload_generation,
                        profiles.route_count(),
                        pending.len(),
                        cause,
                        reload_started.elapsed(),
                    );
                }
            }
        }
        // Stage 1 (accept + non-blocking pre-head pool): accept newly arrived
        // connections even while all `max_in_flight` worker slots are occupied
        // so idle unauthenticated peers can never lock out honest clients.
        let mut made_progress = false;
        if accepting {
            let http_limits = profiles.http_limits();
            let max_burst = match acceptance {
                lifetime::Acceptance::Bounded { max_sessions, .. } => max_sessions
                    .saturating_sub(accepted)
                    .min(ACCEPT_BURST_PER_TICK),
                lifetime::Acceptance::UntilStopped(_) => ACCEPT_BURST_PER_TICK,
            };
            for _ in 0..max_burst {
                if !pre_head.can_admit(Instant::now(), trusted_proxy.is_some()) {
                    break;
                }
                let (stream, peer) = match listener.accept() {
                    Ok(connection) => {
                        idle_accept_poll = IDLE_ACCEPT_POLL_MIN;
                        accept_backoff = TRANSIENT_ACCEPT_BACKOFF_MIN;
                        made_progress = true;
                        connection
                    }
                    Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
                    Err(error) if error.kind() == io::ErrorKind::WouldBlock => break,
                    Err(error) if crate::is_transient_accept_error(&error) => {
                        metrics_registry.record_transient_accept_error();
                        runtime.wait_for(accept_backoff);
                        accept_backoff = accept_backoff
                            .saturating_mul(2)
                            .min(TRANSIENT_ACCEPT_BACKOFF_MAX);
                        break;
                    }
                    Err(source) => {
                        failure = Some(io_error("accept Smart HTTP connection", source));
                        break;
                    }
                };
                accepted += 1;
                // Stage 1 (accept): check trusted-proxy source CIDR before reading
                // a single request byte or scheduling a request worker.
                if let Some(tp) = &trusted_proxy
                    && !tp.allows_peer(peer.ip())
                {
                    let _ = stream.shutdown(Shutdown::Both);
                    drop(stream);
                    refused.fetch_add(1, Ordering::Relaxed);
                    metrics_registry.record_request(
                        metrics::ServiceClass::Unknown,
                        metrics::RequestOutcome::Refused,
                    );
                    metrics_registry.record_refusal_cause(metrics::RefusalCause::ProxyRefused);
                    trusted_proxy::emit_decision_log(&trusted_proxy::DecisionLog {
                        listener: Some(address),
                        peer_class: "out_of_range",
                        stage: "accept",
                        credential_check: "skipped",
                        outcome: "refused",
                        refusal_cause: Some("peer_not_in_allowed_cidr"),
                        forwarded: None,
                        elapsed_ms: 0,
                    });
                    continue;
                }
                let admit_counts = pre_head.admit(
                    stream,
                    peer.ip(),
                    Instant::now(),
                    trusted_proxy.is_some(),
                    http_limits,
                );
                let dropped = admit_counts.evicted.saturating_add(admit_counts.rejected);
                if dropped != 0 {
                    refused.fetch_add(dropped, Ordering::Relaxed);
                    metrics_registry.record_pre_request_refusals(dropped as u64);
                }
            }
            if failure.is_some() {
                break;
            }
        }

        // Advance all pre-head sockets non-blockingly and promote complete heads.
        if pre_head.waiting_len() != 0 {
            let poll = pre_head.poll(profiles.http_limits(), Instant::now());
            if poll.head_timeouts != 0 {
                refused.fetch_add(poll.head_timeouts, Ordering::Relaxed);
                metrics_registry.record_head_timeouts(poll.head_timeouts as u64);
                made_progress = true;
            }
            if poll.pre_request_refusals != 0 {
                refused.fetch_add(poll.pre_request_refusals, Ordering::Relaxed);
                metrics_registry.record_pre_request_refusals(poll.pre_request_refusals as u64);
                made_progress = true;
            }
            if poll.promoted != 0 {
                last_activity = Instant::now();
                idle_accept_poll = IDLE_ACCEPT_POLL_MIN;
                made_progress = true;
            }
        }

        // Dispatch ready connections (which already delivered a valid head) into
        // bounded blocking worker slots.
        while pending.len() < max_in_flight
            && let Some(ready) = pre_head.pop_ready()
        {
            made_progress = true;
            last_activity = Instant::now();
            // Queue time counts against ingress: a queued peer does not acquire
            // a new wall-clock allowance when a blocking worker becomes free.
            let deadline = GitDaemonSessionDeadline::new(
                profiles.first().timeout,
                GitDaemonSessionWorkScaling::FLAT,
            );
            let finished = Arc::new(AtomicBool::new(false));
            let cancel = Arc::new(AtomicBool::new(false));
            let peer_stream = ready.stream.try_clone().ok();
            let completion = Completion {
                finished: Arc::clone(&finished),
                completed: Arc::clone(&completed),
                refused: Arc::clone(&refused),
                success: false,
            };
            let child_profiles = Arc::clone(&profiles);
            let child_metrics = Arc::clone(&metrics_registry);
            let child_auth_limiter = Arc::clone(&auth_limiter);
            let child_cancel = Arc::clone(&cancel);
            match runtime.submit_blocking(move || {
                let mut completion = completion;
                completion.success = serve_connection_with_ingress(
                    ready.stream,
                    deadline,
                    child_profiles.first(),
                    ConnectionIngress {
                        prefetched_head: ready.prefetched_head,
                        known_peer_ip: Some(ready.peer_ip),
                        routes: Some(&child_profiles),
                        metrics: Some(&child_metrics),
                        auth_limiter: Some(&child_auth_limiter),
                        cancel: Some(child_cancel),
                    },
                );
            }) {
                Ok(task) => pending.push(PendingSession {
                    finished,
                    cancel,
                    peer_stream,
                    join: Box::new(move || {
                        task.wait();
                    }),
                }),
                Err(error) => {
                    failure = Some(io_error(
                        "schedule Smart HTTP connection",
                        io::Error::other(error.to_string()),
                    ));
                    break;
                }
            }
        }
        if failure.is_some() {
            break;
        }
        if !made_progress {
            let sleep_budget = if pre_head.is_empty() && pending.is_empty() {
                let current = idle_accept_poll;
                idle_accept_poll = idle_accept_poll.saturating_mul(2).min(IDLE_ACCEPT_POLL_MAX);
                current
            } else {
                IDLE_ACCEPT_POLL_MIN
            };
            runtime.wait_for(sleep_budget);
        }
    }
    let remaining_waiting = pre_head.close_waiting();
    if remaining_waiting != 0 {
        refused.fetch_add(remaining_waiting, Ordering::Relaxed);
        metrics_registry.record_pre_request_refusals(remaining_waiting as u64);
    }
    let remaining_ready = pre_head.close_ready();
    if remaining_ready != 0 {
        refused.fetch_add(remaining_ready, Ordering::Relaxed);
    }
    warmup.request_stop();
    if let Some(worker) = &mut maintenance {
        worker.request_stop();
    }
    #[cfg(target_os = "linux")]
    if let Some(worker) = &mut workflow {
        worker.request_stop();
    }
    if !pending.is_empty() {
        let drain_started = Instant::now();
        let by_signal = controllers
            .drain
            .is_some_and(|controls| (controls.stopped_by_signal)());
        let grace = controllers
            .drain
            .map_or(DEFAULT_SIGNAL_DRAIN_GRACE, |controls| {
                controls.signal_drain_grace
            });
        if by_signal {
            eprintln!("finishing running requests, press Ctrl-C again to stop now");
        }
        let mut cancelled_in_flight = false;
        while !pending.is_empty() {
            let mut idx = 0;
            while idx < pending.len() {
                if pending[idx].finished.load(Ordering::Acquire) {
                    (pending.swap_remove(idx).join)();
                } else {
                    idx += 1;
                }
            }
            if pending.is_empty() {
                break;
            }
            // Reject newly arriving connections during drain so multi-request
            // Git clients fail immediately instead of stalling in the kernel
            // accept backlog.
            for _ in 0..ACCEPT_BURST_PER_TICK {
                match listener.accept() {
                    Ok((stream, _)) => {
                        accepted = accepted.saturating_add(1);
                        refused.fetch_add(1, Ordering::Relaxed);
                        let _ = stream.shutdown(Shutdown::Both);
                        drop(stream);
                    }
                    Err(error) if error.kind() == io::ErrorKind::WouldBlock => break,
                    Err(_) => break,
                }
            }
            let force_now = controllers
                .drain
                .is_some_and(|controls| (controls.force_stop)());
            let grace_expired = by_signal && drain_started.elapsed() >= grace;
            if !cancelled_in_flight && (force_now || grace_expired) {
                cancelled_in_flight = true;
                if force_now {
                    eprintln!(
                        "fg: second termination signal received; stopping running requests now"
                    );
                } else {
                    eprintln!(
                        "fg: signal drain grace ({}s) elapsed; cancelling {} remaining request(s)",
                        grace.as_secs(),
                        pending.len()
                    );
                }
                for child in &pending {
                    child.cancel.store(true, Ordering::Release);
                    if let Some(stream) = &child.peer_stream {
                        let _ = stream.shutdown(Shutdown::Both);
                    }
                }
            }
            runtime.wait_for(Duration::from_millis(20));
        }
    }
    for eviction in pending_evictions {
        (eviction.join)();
    }
    warmup.finish();
    if let Some(listener) = &mut metrics_listener {
        listener.stop_and_join();
    }
    metrics_sampler.stop_and_join();
    drop(shared_profiles);
    drop(shared_roots);
    #[cfg(target_os = "linux")]
    if let (Some(worker), Some(observe)) = (workflow, on_workflow_drained)
        && let Err(error) = worker.finish(observe)
    {
        failure = Some(match failure {
            Some(service) => io_error(
                "drain workflow service after HTTP service failure",
                io::Error::other(format!("{service}; {error}")),
            ),
            None => error,
        });
    }
    if let Some(worker) = maintenance
        && let Err(error) = worker.finish()
    {
        failure = Some(match failure {
            Some(service) => io_error(
                "drain source index maintenance after HTTP service failure",
                io::Error::other(format!("{service}; {error}")),
            ),
            None => error,
        });
    }
    for retired in retired_profiles {
        if let Err(error) = retired.close() {
            log_cleanup(&error);
            failure.get_or_insert_with(|| {
                io_error(
                    "close retired Smart HTTP repository nodes",
                    io::Error::other(error.to_string()),
                )
            });
        }
    }
    if controllers.residency.is_some() || controllers.on_residency_drained.is_some() {
        let residency_snapshot = profiles.residency_snapshot();
        if let Some(observer) = controllers.on_residency_drained {
            observer(&residency_snapshot);
        }
        if controllers.residency.is_some() {
            emit_smart_http_residency(&residency_snapshot);
        }
    }
    if let Err(error) = profiles.close() {
        log_cleanup(&error);
        failure.get_or_insert_with(|| {
            io_error(
                "close pooled Smart HTTP repository nodes",
                io::Error::other(error.to_string()),
            )
        });
    }
    let restored = listener
        .set_nonblocking(false)
        .map_err(|source| io_error("restore HTTP listener", source));
    if let Some(error) = failure {
        if let Err(cleanup) = restored {
            return Err(io_error(
                "HTTP listener cleanup after service failure",
                io::Error::other(format!("{error}; {cleanup}")),
            ));
        }
        return Err(error);
    }
    restored?;
    let completed_sessions = completed.load(Ordering::Acquire);
    let refused_sessions = refused.load(Ordering::Acquire);
    if completed_sessions.checked_add(refused_sessions) != Some(accepted) {
        return Err(invalid_configuration(
            "HTTP service did not settle every accepted child",
        ));
    }
    Ok(GitDaemonServerReceipt {
        accepted_sessions: accepted,
        completed_sessions,
        refused_sessions,
    })
}

fn sweep_retired_profiles(retired: &mut Vec<Arc<routing::Profiles>>) {
    let mut index = 0;
    while index < retired.len() {
        if Arc::strong_count(&retired[index]) == 1 {
            let old = retired.swap_remove(index);
            if let Err(error) = old.close() {
                log_cleanup(&error);
            }
        } else {
            index += 1;
        }
    }
}

fn emit_catalog_reloaded(
    reload_generation: u64,
    diff: routing::CatalogReloadDiff,
    in_flight: usize,
    elapsed: Duration,
) {
    let elapsed_ms = u64::try_from(elapsed.as_millis()).unwrap_or(u64::MAX);
    eprintln!(
        "{{\"type\":\"catalog_reloaded\",\"schema_version\":1,\"reload_generation\":{reload_generation},\"routes_before\":{},\"routes_after\":{},\"routes\":{},\"added\":{},\"removed\":{},\"in_flight\":{in_flight},\"elapsed_ms\":{elapsed_ms}}}",
        diff.routes_before, diff.routes_after, diff.routes_after, diff.added, diff.removed,
    );
}

fn emit_smart_http_residency(snap: &routing::CatalogResidencySnapshot) {
    eprintln!(
        "{{\"type\":\"smart_http_residency\",\"schema_version\":1,\"routes\":{},\"resident_routes\":{},\"dormant_routes\":{},\"peak_in_flight_opens\":{},\"cold_wakes\":{},\"warm_reuses\":{},\"coalesced_waiters\":{},\"total_opens\":{},\"evictions\":{},\"evicted_routes\":{},\"disposable_cache_resets\":{},\"cancelled_opens\":{},\"stale_routing_refusals\":{},\"unavailable_root_refusals\":{},\"racing_close_reclaims\":{}}}",
        snap.route_count,
        snap.resident_routes,
        snap.dormant_routes,
        snap.peak_in_flight_opens,
        snap.total_cold_wakes,
        snap.total_warm_reuses,
        snap.total_coalesced_waiters,
        snap.total_opens,
        snap.total_evictions,
        snap.evicted_routes,
        snap.total_disposable_cache_resets,
        snap.total_cancelled_opens,
        snap.total_stale_routing_refusals,
        snap.total_unavailable_root_refusals,
        snap.total_racing_close_reclaims,
    );
}

fn emit_catalog_reload_refused(
    reload_generation: u64,
    routes_before: usize,
    in_flight: usize,
    cause: routing::CatalogReloadFailure,
    elapsed: Duration,
) {
    let elapsed_ms = u64::try_from(elapsed.as_millis()).unwrap_or(u64::MAX);
    eprintln!(
        "{{\"type\":\"catalog_reload_refused\",\"schema_version\":1,\"reload_generation\":{reload_generation},\"routes_before\":{routes_before},\"in_flight\":{in_flight},\"cause\":\"{}\",\"elapsed_ms\":{elapsed_ms}}}",
        cause.as_str(),
    );
}

fn credential_error(error: CredentialFailure) -> NodeSmartHttpRefusal {
    io_error("load Smart HTTP credentials", io::Error::other(error))
}
fn invalid_configuration(message: &'static str) -> NodeSmartHttpRefusal {
    io_error(
        "configure Smart HTTP service",
        io::Error::new(io::ErrorKind::InvalidInput, message),
    )
}
const fn io_error(operation: &'static str, source: io::Error) -> NodeSmartHttpRefusal {
    NodeSmartHttpRefusal::Io { operation, source }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Status {
    Success,
    NoContent,
    PartialContent,
    BadRequest,
    Unauthorized,
    UnauthorizedMalformedToken,
    Forbidden,
    NotFound,
    Conflict,
    Precondition,
    TooLarge,
    HeaderTooLarge,
    MediaType,
    RangeNotSatisfiable,
    Method,
    Expectation,
    Timeout,
    RateLimited,
    Unavailable,
    /// A state-changing request from another site (frankengit-root-doctrine-x2mv.4.31).
    CrossSite,
    /// Trusted-proxy Stage 2 credential refusal before routing/auth (`frankengit-epic-zy8q.58`).
    ProxyAuthRefused,
}
impl Status {
    const fn line(self) -> &'static str {
        match self {
            Self::Success => "200 OK",
            Self::NoContent => "204 No Content",
            Self::PartialContent => "206 Partial Content",
            Self::BadRequest => "400 Bad Request",
            Self::Unauthorized | Self::UnauthorizedMalformedToken => "401 Unauthorized",
            Self::Forbidden => "403 Forbidden",
            Self::NotFound => "404 Not Found",
            Self::Conflict => "409 Conflict",
            Self::Precondition => "412 Precondition Failed",
            Self::TooLarge => "413 Content Too Large",
            Self::HeaderTooLarge => "431 Request Header Fields Too Large",
            Self::MediaType => "415 Unsupported Media Type",
            Self::RangeNotSatisfiable => "416 Range Not Satisfiable",
            Self::Method => "405 Method Not Allowed",
            Self::Expectation => "417 Expectation Failed",
            Self::Timeout => "408 Request Timeout",
            Self::RateLimited => "429 Too Many Requests",
            Self::Unavailable => "503 Service Unavailable",
            Self::CrossSite => "403 Forbidden",
            Self::ProxyAuthRefused => "403 Forbidden",
        }
    }
}
impl From<CredentialFailure> for Status {
    fn from(error: CredentialFailure) -> Self {
        match error {
            CredentialFailure::UnknownCredential => Self::Unauthorized,
            CredentialFailure::MalformedTokenFormat => Self::UnauthorizedMalformedToken,
            _ => Self::Unavailable,
        }
    }
}
impl From<HttpError> for Status {
    fn from(error: HttpError) -> Self {
        match error {
            HttpError::BodyTooLarge | HttpError::WireBudgetExceeded | HttpError::TooManyChunks => {
                Self::TooLarge
            }
            HttpError::HeadTooLarge | HttpError::TooManyHeaders => Self::HeaderTooLarge,
            HttpError::UnsupportedMediaType | HttpError::UnsupportedContentEncoding => {
                Self::MediaType
            }
            HttpError::UnsupportedExpectation => Self::Expectation,
            HttpError::MethodNotAllowed => Self::Method,
            HttpError::InvalidRoute => Self::NotFound,
            _ => Self::BadRequest,
        }
    }
}
impl From<io::Error> for Status {
    fn from(error: io::Error) -> Self {
        if matches!(
            error.kind(),
            io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock
        ) {
            Self::Timeout
        } else {
            Self::BadRequest
        }
    }
}
impl From<NodeSmartHttpRefusal> for Status {
    fn from(error: NodeSmartHttpRefusal) -> Self {
        match error {
            NodeSmartHttpRefusal::Http(error) => Self::from(*error),
            NodeSmartHttpRefusal::TrailingRequestBytes { .. } => Self::BadRequest,
            NodeSmartHttpRefusal::UnauthenticatedReceive => Self::Unauthorized,
            NodeSmartHttpRefusal::RefWriteScopeDenied
            | NodeSmartHttpRefusal::AuthorizationWithdrawn => Self::Forbidden,
            NodeSmartHttpRefusal::RepositoryRouteMismatch => Self::NotFound,
            // Quota and writer containment precede admission: nothing of the
            // request was admitted, so the client is told to retry later.
            NodeSmartHttpRefusal::ReceiveTransport(error)
                if matches!(*error, NodeReceiveTransportRefusal::QuotaContained { .. }) =>
            {
                Self::RateLimited
            }
            NodeSmartHttpRefusal::ReceiveTransport(error)
                if matches!(*error, NodeReceiveTransportRefusal::CapacityCapExceeded(_)) =>
            {
                match *error {
                    NodeReceiveTransportRefusal::CapacityCapExceeded(refusal) => {
                        match refusal.cap_kind {
                            crate::capacity_quota::CapacityCapKind::WriteCeiling => {
                                Self::RateLimited
                            }
                            crate::capacity_quota::CapacityCapKind::AccountStoredBytes
                            | crate::capacity_quota::CapacityCapKind::RepositorySize => {
                                Self::TooLarge
                            }
                            crate::capacity_quota::CapacityCapKind::ActiveAgentCredentials => {
                                Self::Forbidden
                            }
                        }
                    }
                    _ => Self::Unavailable,
                }
            }
            NodeSmartHttpRefusal::Rpc(error) => match *error {
                RpcError::Http(error) => Self::from(error),
                RpcError::Cancelled => Self::Timeout,
                RpcError::Wire(_)
                | RpcError::Receive(_)
                | RpcError::WrongOperation
                | RpcError::IncompleteRequest
                | RpcError::MultipleCommands
                | RpcError::FailedRequest => Self::BadRequest,
                _ => Self::Unavailable,
            },
            NodeSmartHttpRefusal::Io {
                operation: "read smart HTTP body",
                source,
            } => Self::from(source),
            // Admission errors can follow transmission or partial non-atomic
            // publication. Never classify those as proof of a rejected push.
            _ => Self::Unavailable,
        }
    }
}

/// Authenticate the request and check its route and service permission. It
/// allocates nothing, so a caller may run it before choosing an attempt.
fn authorized_grant(
    request: &RequestHead<'_>,
    raw_head: &[u8],
    profile: &Profile,
) -> Result<credentials::Grant, Status> {
    let grant = profile
        .credentials
        .authenticate_head(request.authorization(), raw_head)
        .map_err(Status::from)?;
    if request.repository_route.as_bytes() != profile.route {
        return Err(Status::NotFound);
    }
    if !grant.permits(request.operation.service())
        || (request.operation.service() == Service::ReceivePack && !profile.allow_receive())
    {
        return Err(Status::Forbidden);
    }
    Ok(grant)
}

fn authenticated_session(
    request: &RequestHead<'_>,
    raw_head: &[u8],
    profile: &Profile,
) -> Result<LoopbackReceiveSession, Status> {
    let grant = authorized_grant(request, raw_head, profile)?;
    let key = retry_key(raw_head)?;
    let key = if request.operation == Operation::Rpc(Service::ReceivePack) {
        key.ok_or(Status::BadRequest)?
    } else {
        b"smart-http-discovery-no-publication".as_slice()
    };
    let key = IdempotencyKey::new(key.to_vec()).map_err(|_| Status::BadRequest)?;
    Ok(grant.session(key))
}

/// Asks the live credential, visibility, collaborator and account records of a
/// running push again, from the route's own profile and not from the grant that
/// was selected when the request arrived. The client's time is spent by now, so
/// the question gets a budget of its own.
fn receive_reauthorization(
    base_profile: &Profile,
    envelope: &head::Envelope<'_>,
    raw_head: &[u8],
    request: &RequestHead<'_>,
    session: &LoopbackReceiveSession,
) -> super::Reauthorization {
    let deadline =
        GitDaemonSessionDeadline::new(base_profile.timeout, GitDaemonSessionWorkScaling::FLAT);
    let current =
        canonical_tokens::authenticate(base_profile, envelope, &deadline).and_then(|canonical| {
            let live = canonical.as_ref().unwrap_or(base_profile);
            let adjusted = access::revalidate_live_route_access(
                live,
                canonical.is_some(),
                envelope,
                raw_head,
                &deadline,
            )?;
            authenticated_session(request, raw_head, adjusted.as_ref().unwrap_or(live))
        });
    match current {
        Ok(current) if current == *session => super::Reauthorization::Unchanged,
        Err(Status::Unavailable | Status::Timeout) => super::Reauthorization::Unavailable,
        Ok(_) | Err(_) => super::Reauthorization::Withdrawn,
    }
}

/// Apply authentication's code-write ceiling to every parsed destination before
/// entering a publisher. Multi-ref commands are checked in full, including
/// deletes and both sides of a rename; no permitted prefix may be published.
fn require_ref_writes<'a>(
    session: &crate::AuthenticatedReceiveSession,
    references: impl IntoIterator<Item = &'a fgit_types::RefName>,
) -> Result<(), issues::ApiError> {
    if references
        .into_iter()
        .all(|name| session.permits_ref_write(name))
    {
        Ok(())
    } else {
        Err(issues::ApiError::new(
            Status::Forbidden,
            "ref_write_scope_denied",
        ))
    }
}

fn retry_key(raw_head: &[u8]) -> Result<Option<&[u8]>, Status> {
    let text = std::str::from_utf8(raw_head).map_err(|_| Status::BadRequest)?;
    let mut key = None;
    for line in text
        .split("\r\n")
        .skip(1)
        .take_while(|line| !line.is_empty())
    {
        let (name, value) = line.split_once(':').ok_or(Status::BadRequest)?;
        if name.eq_ignore_ascii_case("Idempotency-Key") {
            let value = value.trim_matches([' ', '\t']).as_bytes();
            if key.is_some()
                || value.is_empty()
                || value.len() > 128
                || !value.iter().all(u8::is_ascii_graphic)
            {
                return Err(Status::BadRequest);
            }
            key = Some(value);
        }
        if name.eq_ignore_ascii_case("Connection")
            && value
                .split(',')
                .any(|part| part.trim().eq_ignore_ascii_case("Idempotency-Key"))
        {
            return Err(Status::BadRequest);
        }
    }
    Ok(key)
}

fn append_bounded(target: &mut Vec<u8>, bytes: &[u8], maximum: u64) -> Result<(), Status> {
    let next = target
        .len()
        .checked_add(bytes.len())
        .ok_or(Status::TooLarge)?;
    let maximum = usize::try_from(maximum).unwrap_or(usize::MAX);
    if next > maximum {
        return Err(Status::TooLarge);
    }
    if next > target.capacity() {
        let capacity = next.max(target.capacity().saturating_mul(2)).min(maximum);
        target
            .try_reserve_exact(capacity - target.len())
            .map_err(|_| Status::Unavailable)?;
    }
    target.extend_from_slice(bytes);
    Ok(())
}

fn read_head(reader: &mut impl Read, limits: HttpLimits) -> Result<Vec<u8>, Status> {
    let mut bytes = Vec::new();
    let mut buffer = [0_u8; IO_CHUNK];
    loop {
        if head::parse(&bytes, limits)?.is_some() {
            return Ok(bytes);
        }
        let count = buffer
            .len()
            .min(limits.max_head_bytes.saturating_sub(bytes.len()));
        if count == 0 {
            return Err(Status::HeaderTooLarge);
        }
        let read = match reader.read(&mut buffer[..count]) {
            Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
            result => result?,
        };
        if read == 0 {
            return Err(Status::BadRequest);
        }
        append_bounded(&mut bytes, &buffer[..read], limits.max_head_bytes as u64)?;
    }
}

struct CountingReader<'a> {
    inner: DeadlineTcpStream<'a>,
    metrics: Option<&'a metrics::MetricsRegistry>,
}

impl CountingReader<'_> {
    fn cap_deadline(&mut self, deadline: Instant) {
        self.inner.cap_deadline(deadline);
    }
}

impl Read for CountingReader<'_> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let count = self.inner.read(buf)?;
        if let Some(metrics) = self.metrics {
            metrics.add_bytes_in(count as u64);
        }
        Ok(count)
    }
}

struct ResponseWriter<'a> {
    inner: DeadlineTcpStream<'a>,
    timeout: GitDaemonSessionTimeout,
    started: bool,
    preserve_request_deadline: bool,
    agent: Option<crate::agent_credentials::AgentRequest>,
    agent_bytes: u64,
}
impl Write for ResponseWriter<'_> {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        if let Some(agent) = &self.agent {
            let next = self
                .agent_bytes
                .checked_add(bytes.len() as u64)
                .ok_or_else(|| io::Error::other("agent response budget exceeded"))?;
            agent.check(0, next).map_err(|_| {
                io::Error::other("agent response expired or exceeded its byte budget")
            })?;
        }
        if !self.started {
            if !self.preserve_request_deadline {
                self.inner.restart_deadline(GitDaemonSessionDeadline::new(
                    self.timeout,
                    GitDaemonSessionWorkScaling::FLAT,
                ));
            }
            self.started = true;
        }
        let written = self.inner.write(bytes)?;
        self.agent_bytes += written as u64;
        Ok(written)
    }
    fn flush(&mut self) -> io::Result<()> {
        self.inner.flush()
    }
}

/// Early upload output (the prefix and keepalives written while the pack is
/// prepared, frankengit-bqhn) belongs to the preparation's work clock. It must
/// neither start nor spend this response's finite output phase, which begins
/// when the pack or a terminal refusal follows.
impl crate::UploadResponseWriter for ResponseWriter<'_> {
    fn bound_preparation_write(&mut self, until: Instant) {
        if !self.preserve_request_deadline {
            self.inner
                .restart_deadline(GitDaemonSessionDeadline::ending_at(until));
        }
        self.started = true;
    }

    fn begin_output_phase(&mut self) {
        if !self.preserve_request_deadline {
            self.inner.restart_deadline(GitDaemonSessionDeadline::new(
                self.timeout,
                GitDaemonSessionWorkScaling::FLAT,
            ));
        }
        self.started = true;
    }
}

#[derive(Clone)]
enum UploadUnavailable {
    Repository,
    SessionDeadline,
    /// An operator-configured serving bound refused the read before any
    /// response; this is its allowlisted public cause (frankengit-ryqh).
    ConfiguredBound(String),
}

impl UploadUnavailable {
    fn from_refusal(error: &NodeSmartHttpRefusal) -> Self {
        if let NodeSmartHttpRefusal::Serve(serve) = error
            && let crate::NodeGitDaemonServeRefusal::Transport(transport) = serve.as_ref()
            && matches!(
                transport.as_ref(),
                crate::GitDaemonTransportRefusal::SessionDeadlineExceeded { .. }
            )
        {
            return Self::SessionDeadline;
        }
        if let Some(message) = super::upload_refusal::configured_bound_message(error) {
            return Self::ConfiguredBound(String::from_utf8_lossy(&message).into_owned());
        }
        Self::Repository
    }
}

fn sanitize_operator_log_detail(detail: &impl std::fmt::Display) -> String {
    detail
        .to_string()
        .chars()
        .map(|character| {
            if character.is_control() {
                ' '
            } else {
                character
            }
        })
        .collect()
}

fn format_upload_error(
    operation: Operation,
    started: bool,
    error: &NodeSmartHttpRefusal,
) -> String {
    let phase = match operation {
        Operation::Discover(_) => "discovery",
        Operation::Rpc(_) => "fetch",
    };
    let detail = sanitize_operator_log_detail(error);
    if started {
        format!("Smart HTTP upload {phase} ended after starting response: {detail}")
    } else {
        format!("Smart HTTP upload {phase} refused before response: {detail}")
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum RateLimitedNotice {
    PushBusy {
        code: &'static str,
        retry_after_secs: u64,
    },
    WriteCapacityCap {
        retry_after_secs: u64,
    },
    TooManyRequests {
        retry_after_secs: u64,
    },
}

impl RateLimitedNotice {
    fn from_refusal(error: &NodeSmartHttpRefusal) -> Option<Self> {
        let NodeSmartHttpRefusal::ReceiveTransport(transport) = error else {
            return None;
        };
        match transport.as_ref() {
            NodeReceiveTransportRefusal::QuotaContained { code, expires_secs } => {
                Some(Self::PushBusy {
                    code,
                    retry_after_secs: (*expires_secs).max(1),
                })
            }
            NodeReceiveTransportRefusal::CapacityCapExceeded(refusal)
                if matches!(
                    refusal.cap_kind,
                    crate::capacity_quota::CapacityCapKind::WriteCeiling
                ) =>
            {
                Some(Self::WriteCapacityCap {
                    retry_after_secs: 60,
                })
            }
            _ => None,
        }
    }

    const fn retry_after_secs(self) -> u64 {
        match self {
            Self::PushBusy {
                retry_after_secs, ..
            }
            | Self::WriteCapacityCap { retry_after_secs }
            | Self::TooManyRequests { retry_after_secs } => retry_after_secs,
        }
    }

    fn body(self) -> String {
        match self {
            Self::PushBusy {
                code,
                retry_after_secs,
            } => format!(
                "server is busy ({code}); this push changed nothing; retry after {retry_after_secs}s\n"
            ),
            Self::WriteCapacityCap { retry_after_secs } => format!(
                "server is busy (write rate cap exceeded); this push changed nothing; retry after {retry_after_secs}s\n"
            ),
            Self::TooManyRequests { retry_after_secs } => format!(
                "server is busy (too many requests); nothing was changed; retry after {retry_after_secs}s\n"
            ),
        }
    }
}

#[cfg(test)]
fn write_error(
    writer: &mut impl Write,
    version: HttpVersion,
    status: Status,
    upload: Option<UploadUnavailable>,
) -> io::Result<()> {
    write_error_with_notice(writer, version, status, upload, None)
}

fn write_error_with_notice(
    writer: &mut impl Write,
    version: HttpVersion,
    status: Status,
    upload: Option<UploadUnavailable>,
    rate_limited: Option<RateLimitedNotice>,
) -> io::Result<()> {
    let version = match version {
        HttpVersion::Http10 => "HTTP/1.0",
        HttpVersion::Http11 => "HTTP/1.1",
    };
    let configured_bound;
    let rate_limited_body;
    let rate_limited_header;
    let body = if status == Status::Unavailable {
        match upload {
            Some(UploadUnavailable::SessionDeadline) => {
                "upload-pack session deadline exceeded; the operator can raise --session-timeout-secs\n"
            }
            Some(UploadUnavailable::ConfiguredBound(message)) => {
                configured_bound = format!("{message}\n");
                configured_bound.as_str()
            }
            Some(UploadUnavailable::Repository) => "repository read unavailable; retry the fetch\n",
            None => {
                "repository operation unavailable; a push may already be committed; retry with the same Idempotency-Key\n"
            }
        }
    } else if status == Status::RateLimited {
        let notice = rate_limited.unwrap_or(RateLimitedNotice::TooManyRequests {
            retry_after_secs: 60,
        });
        rate_limited_body = notice.body();
        rate_limited_body.as_str()
    } else if status == Status::UnauthorizedMalformedToken {
        "Smart HTTP request refused: token has an unsupported format; accepted token formats are 64 lowercase hexadecimal characters, fg_pat_<64 lowercase hex>, or fgagent_<64 lowercase hex>\n"
    } else if status == Status::CrossSite {
        "cross-site request refused: its Origin (or Sec-Fetch-Site) is not this server; nothing was changed\n"
    } else if status == Status::ProxyAuthRefused {
        "trusted-proxy request refused: missing or invalid proxy credential\n"
    } else {
        "Smart HTTP request refused\n"
    };
    let extra = match status {
        Status::Unauthorized | Status::UnauthorizedMalformedToken => AUTHENTICATION_CHALLENGES,
        Status::RateLimited => {
            let secs = rate_limited.map_or(60, RateLimitedNotice::retry_after_secs);
            rate_limited_header = format!("Retry-After: {secs}\r\n");
            rate_limited_header.as_str()
        }
        Status::Method => "Allow: GET, POST\r\n",
        _ => "",
    };
    write!(
        writer,
        "{version} {}\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Length: {}\r\nCache-Control: no-store\r\nConnection: close\r\n{extra}\r\n{body}",
        status.line(),
        body.len()
    )?;
    writer.flush()
}

/// Whether a request is a cross-site state change to refuse before any route
/// runs (frankengit-root-doctrine-x2mv.4.31).
///
/// GET and HEAD are never refused here; every other method must come from this
/// listener's own origin whenever a browser says anything about its source:
/// - `Sec-Fetch-Site`, when present, must be `same-origin` or `none` (a
///   user-initiated navigation); `same-site` and `cross-site` are refused.
/// - A serialized `Origin` must be one of this listener's own origins, or the
///   operator's trusted origin (an external TLS terminator's public origin).
/// - An opaque (`null`) or absent `Origin` is accepted only with a browser's
///   `same-origin` statement, and then the target's own authority, the `Host`,
///   must name this listener or the trusted origin. The Fetch standard sends
///   `Origin: null` for a POST whose mode is not `cors` under
///   `Referrer-Policy: no-referrer`, the shell clients' request shape (Chrome
///   154 was observed sending the serialized origin instead); a DNS-rebinding
///   page fails the Host check.
/// - With neither header the client is not a browser (stock Git, `curl`) and
///   authenticates explicitly; it is not refused here.
///
/// Own origins come from the accepted socket's local address and the
/// operator's configuration, never from a request header, so no request can
/// name itself as this server.
#[cfg(test)]
fn refuses_cross_site(
    envelope: &head::Envelope<'_>,
    local: Option<SocketAddr>,
    trusted: Option<&HttpTrustedOrigin>,
) -> bool {
    refuses_cross_site_with_forwarded(envelope, local, trusted, None)
}

fn refuses_cross_site_with_forwarded(
    envelope: &head::Envelope<'_>,
    local: Option<SocketAddr>,
    trusted: Option<&HttpTrustedOrigin>,
    forwarded: Option<&trusted_proxy::ForwardedOrigin>,
) -> bool {
    #[cfg(unix)]
    let overridden_upload = lfs::overrides_read_method(envelope);
    #[cfg(not(unix))]
    let overridden_upload = false;
    if matches!(envelope.method, "GET" | "HEAD") && !overridden_upload {
        return false;
    }
    let site = envelope.sec_fetch_site;
    if site.is_some_and(|site| {
        !site.eq_ignore_ascii_case("same-origin") && !site.eq_ignore_ascii_case("none")
    }) {
        return true;
    }
    let listener = |authority: &str| local.is_some_and(|local| is_own_authority(authority, local));
    let own = |authority: &str| {
        listener(authority)
            || trusted.is_some_and(|trusted| authority.eq_ignore_ascii_case(trusted.authority()))
            || forwarded
                .and_then(|fwd| fwd.host.as_deref())
                .is_some_and(|host| authority.eq_ignore_ascii_case(host))
    };
    match envelope.origin {
        Some(origin) if origin != "null" => {
            !(origin.strip_prefix("http://").is_some_and(listener)
                || trusted.is_some_and(|trusted| origin.eq_ignore_ascii_case(trusted.as_str()))
                || forwarded.is_some_and(|fwd| fwd.matches_browser_origin(origin, envelope.host)))
        }
        _ if site.is_some_and(|site| site.eq_ignore_ascii_case("same-origin")) => {
            !envelope.host.is_some_and(own)
        }
        Some(_) => true,
        None => false,
    }
}

/// Whether `authority` names this listener: its literal address and port, or
/// `localhost` and the port for a loopback listener. Port 80 may be omitted,
/// as browsers do for the default port. Host names compare case-insensitively.
fn is_own_authority(authority: &str, local: SocketAddr) -> bool {
    let port = local.port();
    let address = match local.ip() {
        IpAddr::V4(ip) => ip.to_string(),
        IpAddr::V6(ip) => format!("[{ip}]"),
    };
    let loopback = local.ip().is_loopback().then_some("localhost");
    let names = |name: &str| {
        [Some(address.as_str()), loopback]
            .into_iter()
            .flatten()
            .any(|host| name.eq_ignore_ascii_case(host))
    };
    authority
        .rsplit_once(':')
        .is_some_and(|(name, digits)| digits == port.to_string() && names(name))
        || (port == 80 && names(authority))
}

/// The native API accepts only explicit Bearer credentials.
///
/// A browser caches Basic credentials after a Basic challenge (git routes
/// issue one for credential helpers) and replays them automatically on
/// same-origin requests, including cross-site form posts. The shipped browser
/// shell always sends an explicit Bearer header, so refusing the Basic scheme
/// here removes ambient credentials from every issue, pull request, source and
/// outcome route (frankengit-root-doctrine-x2mv.4.31).
pub(super) fn bearer_only(authorization: Option<&str>) -> Option<&str> {
    authorization.filter(|value| {
        value
            .split_once(' ')
            .is_some_and(|(scheme, _)| scheme.eq_ignore_ascii_case("bearer"))
    })
}

#[cfg(test)]
fn serve_connection(
    stream: TcpStream,
    deadline: GitDaemonSessionDeadline,
    profile: &Profile,
) -> bool {
    serve_connection_with_routes(stream, deadline, profile, None)
}

#[cfg(test)]
fn serve_connection_with_routes(
    stream: TcpStream,
    deadline: GitDaemonSessionDeadline,
    ingress: &Profile,
    routes: Option<&routing::Profiles>,
) -> bool {
    serve_connection_with_routes_and_metrics(stream, deadline, ingress, routes, None)
}

struct ConnectionIngress<'a> {
    prefetched_head: Vec<u8>,
    known_peer_ip: Option<std::net::IpAddr>,
    routes: Option<&'a routing::Profiles>,
    metrics: Option<&'a Arc<metrics::MetricsRegistry>>,
    auth_limiter: Option<&'a Arc<ingress::AuthFailureLimiter>>,
    cancel: Option<Arc<AtomicBool>>,
}

#[cfg(test)]
fn serve_connection_with_routes_and_metrics(
    stream: TcpStream,
    deadline: GitDaemonSessionDeadline,
    ingress: &Profile,
    routes: Option<&routing::Profiles>,
    metrics: Option<&Arc<metrics::MetricsRegistry>>,
) -> bool {
    serve_connection_with_ingress(
        stream,
        deadline,
        ingress,
        ConnectionIngress {
            prefetched_head: Vec::new(),
            known_peer_ip: None,
            routes,
            metrics,
            auth_limiter: None,
            cancel: None,
        },
    )
}

fn serve_connection_with_ingress(
    mut stream: TcpStream,
    deadline: GitDaemonSessionDeadline,
    ingress: &Profile,
    ctx: ConnectionIngress<'_>,
) -> bool {
    let ConnectionIngress {
        prefetched_head,
        known_peer_ip,
        routes,
        metrics,
        auth_limiter,
        cancel,
    } = ctx;
    let _in_flight = metrics.map(metrics::MetricsRegistry::begin_request);
    let peer_ip = known_peer_ip.or_else(|| stream.peer_addr().ok().map(|addr| addr.ip()));
    if stream.set_nonblocking(false).is_err() {
        return false;
    }
    let local = stream.local_addr().ok();
    let Ok(mut output) = stream.try_clone() else {
        return false;
    };
    let admission_deadline = deadline.clone();
    let metrics_ref = metrics.map(Arc::as_ref);
    let limits = routes.map_or(ingress.http, routing::Profiles::http_limits);
    let initial_head_result = if prefetched_head.is_empty() {
        let head_timeout =
            GitDaemonSessionTimeout::try_new(ingress.config.http_ingress_policy().head_timeout())
                .unwrap_or(ingress.timeout);
        let head_deadline =
            GitDaemonSessionDeadline::new(head_timeout, GitDaemonSessionWorkScaling::FLAT);
        let mut head_reader = CountingReader {
            inner: DeadlineTcpStream::new(&mut stream, head_deadline).with_cancel(cancel.clone()),
            metrics: metrics_ref,
        };
        read_head(&mut head_reader, limits)
    } else {
        if let Some(active_metrics) = metrics_ref {
            active_metrics.add_bytes_in(prefetched_head.len() as u64);
        }
        Ok(prefetched_head)
    };
    let mut reader = CountingReader {
        inner: DeadlineTcpStream::new(&mut stream, deadline.clone()).with_cancel(cancel.clone()),
        metrics: metrics_ref,
    };
    let mut writer = ResponseWriter {
        inner: DeadlineTcpStream::new(&mut output, deadline).with_cancel(cancel.clone()),
        timeout: ingress.timeout,
        started: false,
        preserve_request_deadline: false,
        agent: None,
        agent_bytes: 0,
    };
    let mut version = HttpVersion::Http11;
    let mut service_class = metrics::ServiceClass::Unknown;
    let mut metrics_handled = false;
    let mut native = false;
    let mut native_mutation = false;
    let mut protection_api = false;
    let mut default_branch_api = false;
    let mut graph_views_api = false;
    let mut pull_api = false;
    let mut milestone_api = false;
    let mut discussion_api = false;
    let mut queue_api = false;
    let mut source_api = false;
    let mut api_error = None;
    let mut error_context: Option<issues::HttpErrorContext> = None;
    let mut recovery = false;
    let mut recovery_error = None;
    let mut upload_unavailable = None;
    let mut rate_limited = None;
    let req_started = Instant::now();
    let trusted_proxy_active = ingress.config.http_trusted_proxy().is_some();
    let mut proxy_credential_check: &'static str = "skipped";
    let mut proxy_forwarded: Option<trusted_proxy::ForwardedOrigin> = None;
    let mut proxy_logged = false;
    // Git sends its first request without credentials and signs in after the
    // 401. Only a refused credential is a failed sign-in
    // (frankengit-normal-sign-in-hits-limit-77i0x).
    let mut credential_presented = false;
    // Known as soon as the request turns out to name a repository.
    let mut malformed_token = None;
    let mut served = (|| -> Result<(), Status> {
        let bytes = initial_head_result?;
        // This shared policy precedes every adapter return, including an
        // authentication/key refusal or a discovery redirect. Otherwise an
        // adapter can reveal whether the configured repository route matched.
        let envelope = head::parse(&bytes, limits)?.ok_or(Status::BadRequest)?;
        version = envelope.version;
        credential_presented = envelope.authorization().is_some();
        if !trusted_proxy_active
            && credential_presented
            && let Some(ip) = peer_ip
            && let Some(limiter) = auth_limiter
            && limiter.is_limited(ip, Instant::now())
        {
            if let Some(active_metrics) = metrics_ref {
                active_metrics.record_auth_rate_limited();
            }
            return Err(Status::RateLimited);
        }
        // Stage 2 (proxy_auth): verify proxy credential in constant time before
        // cross-site checks, routing, or repository authentication. Forwarded
        // headers are extracted ONLY if this check passes.
        if let Some(tp) = ingress.config.http_trusted_proxy() {
            match tp.verify_request_head(&bytes[..envelope.consumed]) {
                trusted_proxy::ProxyAuthOutcome::Passed {
                    credential_check,
                    forwarded,
                } => {
                    proxy_credential_check = credential_check;
                    proxy_forwarded = forwarded;
                }
                trusted_proxy::ProxyAuthOutcome::Refused {
                    credential_check,
                    refusal_cause,
                } => {
                    proxy_credential_check = credential_check;
                    proxy_logged = true;
                    trusted_proxy::emit_decision_log(&trusted_proxy::DecisionLog {
                        listener: local,
                        peer_class: "in_range",
                        stage: "proxy_auth",
                        credential_check,
                        outcome: "refused",
                        refusal_cause: Some(refusal_cause),
                        forwarded: None,
                        elapsed_ms: req_started.elapsed().as_millis(),
                    });
                    return Err(Status::ProxyAuthRefused);
                }
            }
        }
        if refuses_cross_site_with_forwarded(
            &envelope,
            local,
            ingress.config.http_trusted_origin(),
            proxy_forwarded.as_ref(),
        ) {
            return Err(Status::CrossSite);
        }
        if metrics::is_route(envelope.target) {
            service_class = metrics::ServiceClass::Metrics;
            metrics_handled = true;
            writer.preserve_request_deadline = true;
            let fallback;
            let active_metrics = match metrics_ref {
                Some(active) => active,
                None => {
                    fallback = metrics::MetricsRegistry::new();
                    &fallback
                }
            };
            let ctx = metrics::MetricsRequestContext {
                ingress,
                routes,
                metrics: active_metrics,
                peer_ip,
                allow_loopback_unauth: false,
            };
            return metrics::serve_metrics_request(
                &ctx,
                &envelope,
                &bytes[..envelope.consumed],
                &bytes[envelope.consumed..],
                &mut writer,
                &admission_deadline,
            );
        }
        // The deployment home is outside any individual repository route.
        // Discovery authenticates every catalog member independently and does
        // not lease a node or grant publication. Keep the original read deadline.
        if discovery::is_route(envelope.target) {
            service_class = metrics::ServiceClass::Discovery;
            writer.preserve_request_deadline = true;
            return discovery::serve_head(
                ingress,
                routes,
                &envelope,
                &bytes[..envelope.consumed],
                &bytes[envelope.consumed..],
                &mut writer,
                &admission_deadline,
            );
        }
        // Select the response contracts handled below before route lookup or
        // authentication. Unknown catalog routes preserve these typed native
        // refusals, including canonical agent outcome-recovery uncertainty.
        recovery = envelope
            .target
            .split('?')
            .next()
            .is_some_and(|path| path.contains("/api/v1/outcomes"));
        protection_api = protection::is_route(envelope.target);
        default_branch_api = default_branch::is_route(envelope.target);
        graph_views_api = graph_views::is_route(envelope.target);
        queue_api = queues::is_route(envelope.target);
        discussion_api = discussions::is_route(envelope.target);
        source_api = envelope
            .target
            .split('?')
            .next()
            .is_some_and(|path| path.contains("/api/v1/source"));
        pull_api = envelope
            .target
            .split('?')
            .next()
            .is_some_and(|path| path.contains("/api/v1/pulls"));
        milestone_api = envelope
            .target
            .split('?')
            .next()
            .is_some_and(|path| path.contains("/api/v1/milestones"));
        native = protection_api
            || default_branch_api
            || graph_views_api
            || queue_api
            || discussion_api
            || source_api
            || pull_api
            || milestone_api
            || envelope
                .target
                .split('?')
                .next()
                .is_some_and(|path| path.contains("/api/v1/notifications"))
            || envelope
                .target
                .split('?')
                .next()
                .is_some_and(|path| path.contains("/api/v1/issues"));
        native_mutation = native && envelope.method == "POST" && !source_api;
        if recovery {
            service_class = metrics::ServiceClass::Outcomes;
        } else if native {
            service_class = metrics::ServiceClass::NativeApi;
        } else {
            let path = envelope.target.split('?').next().unwrap_or("");
            if path.contains("/info/lfs") {
                service_class = metrics::ServiceClass::Lfs;
            } else if path.contains("/api/v1/artifacts") {
                service_class = metrics::ServiceClass::Artifacts;
            } else if path.contains("/api/v1/releases")
                || path.contains("/api/v1/attachments")
                || path.contains("/api/v1/account")
                || path.contains("/api/v1/visibility")
                || path.contains("/api/v1/collaborators")
            {
                service_class = metrics::ServiceClass::NativeApi;
            } else if path.ends_with("/ui") || path.contains("/ui/") {
                service_class = metrics::ServiceClass::Browser;
            } else if path.ends_with("/git-receive-pack")
                || envelope.target.contains("service=git-receive-pack")
            {
                service_class = metrics::ServiceClass::GitReceive;
            } else if path.ends_with("/git-upload-pack")
                || envelope.target.contains("service=git-upload-pack")
            {
                service_class = metrics::ServiceClass::GitUpload;
            }
        }
        malformed_token = Some(credentials::has_malformed_token(envelope.authorization()));
        // A repository that is not in the catalog passes the same identity checks
        // as a private one and is refused after them. Refusing it here would show
        // which names exist whenever the identity store cannot be read
        // (`frankengit-epic-zy8q.28`).
        let stand_in;
        let (base_profile, absent) = match routes {
            Some(routes) => {
                if let Some(profile) = routes.select(envelope.target) {
                    (profile, false)
                } else {
                    stand_in = routes
                        .stand_in_for_absent(envelope.target)
                        .ok_or(Status::Unauthorized)?;
                    (&stand_in, true)
                }
            }
            None => (ingress, false),
        };
        error_context = Some(issues::HttpErrorContext::from_profile(base_profile));
        let profile = base_profile;
        // The catalog's header parser admits the largest configured body
        // envelope only for routing. The selected repository's own tighter
        // limits apply before any authentication, redirect, or body read.
        let pre_envelope = head::parse(&bytes, profile.http)?.ok_or(Status::BadRequest)?;
        // Authenticate canonical `fg_pat_` personal access tokens BEFORE
        // `stock_receive::adapt` so stock `git push` receive-pack discovery and
        // attempt-scoped RPCs authenticate live against `RepositoryAuthorityHead`
        // (and revoked/malformed `fg_pat_` tokens refuse immediately with 401
        // before minting any receive nonce).
        let is_account_route = accounts::is_route(pre_envelope.target, &profile.route);
        let is_plane_route = plane_channel::is_route(pre_envelope.target, &profile.route);
        let canonical_profile = if !is_plane_route && !is_account_route {
            canonical_tokens::authenticate(profile, &pre_envelope, &admission_deadline)?
        } else {
            None
        };
        let profile = canonical_profile.as_ref().unwrap_or(profile);
        // Unified canonical repository visibility & collaborator chokepoint
        // (`frankengit-epic-zy8q.28`). Runs BEFORE `stock_receive::adapt`,
        // `browser`, `events`, `outcomes`, `releases_attachments`, `artifacts`,
        // `lfs`, `agent`, and all native/Git handlers so unauthorized requests
        // to a private repository return `Err(Status::Unauthorized)` at the
        // exact same point as an absent repository route.
        let (access_profile, private_special_route) = if !is_plane_route && !is_account_route {
            match access::enforce_route_access(
                profile,
                canonical_profile.is_some(),
                &pre_envelope,
                &bytes[..pre_envelope.consumed],
                &mut writer,
                &admission_deadline,
            )? {
                access::RouteAccessOutcome::Continue(adjusted) => (adjusted, false),
                access::RouteAccessOutcome::RefusedWritten => return Ok(()),
            }
        } else {
            let is_private = access::enforce_private_special_route_access(
                profile,
                is_account_route,
                is_plane_route,
                &pre_envelope,
                local,
                &admission_deadline,
            )?;
            (None, is_private)
        };
        if absent {
            return Err(Status::Unauthorized);
        }
        let profile = access_profile.as_ref().unwrap_or(profile);
        let Some(bytes) = stock_receive::adapt(bytes, profile, &mut version, &mut writer)? else {
            return Ok(());
        };
        let envelope = head::parse(&bytes, profile.http)?.ok_or(Status::BadRequest)?;
        version = envelope.version;
        if access::is_route(envelope.target, &profile.route) {
            return access::serve(
                profile,
                &envelope,
                &bytes[..envelope.consumed],
                &bytes[envelope.consumed..],
                &mut reader,
                &mut writer,
                &admission_deadline,
            );
        }
        if usage::is_route(envelope.target, &profile.route) {
            return usage::serve(
                profile,
                &envelope,
                &bytes[..envelope.consumed],
                &mut writer,
                &admission_deadline,
            );
        }
        if accounts::is_route(envelope.target, &profile.route) {
            return accounts::serve(
                profile,
                &envelope,
                &bytes[envelope.consumed..],
                &mut reader,
                &mut writer,
                &admission_deadline,
            );
        }
        if plane_channel::is_route(envelope.target, &profile.route) {
            return plane_channel::serve(
                profile,
                &envelope,
                &bytes[envelope.consumed..],
                &mut reader,
                &mut writer,
                local,
                private_special_route,
            );
        }
        let prior_capacity_owner = profile.credentials.capacity_storage_account();
        let agent_profile = if canonical_profile.is_none() {
            agent::authenticate(
                profile,
                &envelope,
                &bytes[..envelope.consumed],
                &admission_deadline,
            )?
            .map(|(mut profile, request)| {
                if let Some(owner) = prior_capacity_owner {
                    profile.credentials = profile.credentials.with_capacity_storage_account(owner);
                }
                reader.cap_deadline(request.deadline());
                writer.inner.cap_deadline(request.deadline());
                writer.agent = Some(request);
                profile
            })
        } else {
            None
        };
        let profile = agent_profile.as_ref().unwrap_or(profile);
        if releases_attachments::is_route(envelope.target, &profile.route) {
            writer.preserve_request_deadline = true;
            return releases_attachments::serve(
                releases_attachments::ServeContext {
                    profile,
                    envelope: &envelope,
                    raw_head: &bytes[..envelope.consumed],
                    read_ahead: &bytes[envelope.consumed..],
                    deadline: &admission_deadline,
                },
                &mut reader,
                &mut writer,
            );
        }
        #[cfg(unix)]
        if lfs::is_route(envelope.target, &profile.route) {
            // LFS may verify and spool a large payload before writing headers.
            // Intake, verification and delivery share the original deadline;
            // neither 100 Continue nor the final response renews it.
            writer.preserve_request_deadline = true;
            return lfs::serve_head(
                profile,
                &envelope,
                &bytes[..envelope.consumed],
                &bytes[envelope.consumed..],
                &mut reader,
                &mut writer,
                &admission_deadline,
                local,
            );
        }
        #[cfg(unix)]
        if artifacts::is_route(envelope.target) {
            return artifacts::serve(
                profile,
                &envelope,
                &bytes[..envelope.consumed],
                &bytes[envelope.consumed..],
                &mut writer,
                &admission_deadline,
            );
        }
        if browser::serve(profile, &envelope, &bytes[envelope.consumed..], &mut writer)? {
            return Ok(());
        }
        if events::is_route(envelope.target) {
            // The read-only adapter owns its typed response and pooled-node
            // cleanup. It never enters Git receive or takes a writer slot.
            return events::serve_head(
                &events::ServeRequest {
                    base_profile,
                    profile,
                    envelope: &envelope,
                    raw_head: &bytes[..envelope.consumed],
                    read_ahead: &bytes[envelope.consumed..],
                    deadline: &admission_deadline,
                },
                &mut writer,
            );
        }
        if recovery {
            // This read-only child has no mutation intake/Serving transition.
            // It uses its own scoped quota and always closes before returning.
            return outcomes::serve(
                profile,
                &envelope,
                &bytes[..envelope.consumed],
                &bytes[envelope.consumed..],
                &mut writer,
            )
            .map_err(|error| {
                recovery_error = Some(error);
                error.status
            });
        }
        let default_branch_request = if default_branch_api {
            Some(
                default_branch::Request::parse(&envelope)
                    .map_err(|error| api_error.insert(error).status)?,
            )
        } else {
            None
        };
        if let Some(request) = &default_branch_request {
            native_mutation = request.is_mutation();
            if !request.is_mutation() {
                writer.preserve_request_deadline = true;
            }
        }
        let graph_view_request = if default_branch_request.is_none() && graph_views_api {
            writer.preserve_request_deadline = true;
            Some(
                graph_views::Request::parse(&envelope)
                    .map_err(|error| api_error.insert(error).status)?,
            )
        } else {
            None
        };
        let protection_request =
            if default_branch_request.is_none() && graph_view_request.is_none() && protection_api {
                Some(
                    protection::Request::parse(&envelope)
                        .map_err(|error| api_error.insert(error).status)?,
                )
            } else {
                None
            };
        if let Some(request) = &protection_request {
            native_mutation = request.is_mutation();
        }
        let queue_request = if default_branch_request.is_none()
            && graph_view_request.is_none()
            && protection_request.is_none()
            && queue_api
        {
            Some(
                queues::Request::parse(&envelope)
                    .map_err(|error| api_error.insert(error).status)?,
            )
        } else {
            None
        };
        if let Some(request) = &queue_request {
            native_mutation = request.is_mutation();
        }
        let source_request = if default_branch_request.is_none()
            && graph_view_request.is_none()
            && protection_request.is_none()
            && queue_request.is_none()
            && source_api
        {
            Some(
                source::Request::parse(&envelope)
                    .map_err(|error| api_error.insert(error).status)?,
            )
        } else {
            None
        };
        if let Some(request) = &source_request {
            native_mutation = request.is_mutation();
            // A complete archive may spend most of its lifetime collecting
            // source. Starting its binary response cannot renew that budget.
            if request.is_archive() || request.is_progressive() {
                writer.preserve_request_deadline = true;
            }
        }
        let pull_request = if default_branch_request.is_none()
            && graph_view_request.is_none()
            && protection_request.is_none()
            && queue_request.is_none()
            && source_request.is_none()
        {
            pulls::Request::parse(&envelope).map_err(|error| api_error.insert(error).status)?
        } else {
            None
        };
        if let Some(request) = &pull_request {
            native_mutation = request.is_mutation();
            if request.preserves_deadline() {
                writer.preserve_request_deadline = true;
            }
        }
        let discussion_request = if default_branch_request.is_none()
            && graph_view_request.is_none()
            && protection_request.is_none()
            && queue_request.is_none()
            && source_request.is_none()
            && pull_request.is_none()
            && discussion_api
        {
            Some(
                discussions::Request::parse(&envelope)
                    .map_err(|error| api_error.insert(error).status)?,
            )
        } else {
            None
        };
        if let Some(request) = &discussion_request {
            native_mutation = request.is_mutation();
        }
        let issue_request = if default_branch_request.is_none()
            && graph_view_request.is_none()
            && protection_request.is_none()
            && queue_request.is_none()
            && source_request.is_none()
            && pull_request.is_none()
            && discussion_request.is_none()
        {
            issues::Request::parse(&envelope).map_err(|error| api_error.insert(error).status)?
        } else {
            None
        };
        if let Some(request) = &issue_request {
            native_mutation = request.is_mutation();
        }
        let git_request = if default_branch_request.is_none()
            && graph_view_request.is_none()
            && protection_request.is_none()
            && queue_request.is_none()
            && source_request.is_none()
            && discussion_request.is_none()
            && issue_request.is_none()
            && pull_request.is_none()
        {
            Some(parse_head(&bytes, profile.http)?.ok_or(Status::BadRequest)?)
        } else {
            None
        };
        if git_request
            .as_ref()
            .is_some_and(|request| request.operation.service() == Service::UploadPack)
        {
            upload_unavailable = Some(UploadUnavailable::Repository);
        }
        let mut source_read_grant = None;
        let session = if let Some(request) = &default_branch_request {
            default_branch::authenticate(request, &envelope, &bytes[..envelope.consumed], profile)
                .map_err(|error| api_error.insert(error).status)?
        } else if let Some(request) = &graph_view_request {
            graph_views::authenticate(request, &envelope, &bytes[..envelope.consumed], profile)
                .map_err(|error| api_error.insert(error).status)?
        } else if let Some(request) = &protection_request {
            protection::authenticate(request, &envelope, &bytes[..envelope.consumed], profile)
                .map_err(|error| api_error.insert(error).status)?
        } else if let Some(request) = &queue_request {
            queues::authenticate(request, &envelope, &bytes[..envelope.consumed], profile)
                .map_err(|error| api_error.insert(error).status)?
        } else if let Some(request) = &source_request {
            source::authenticate(request, &envelope, &bytes[..envelope.consumed], profile)
                .map(|(session, read)| {
                    source_read_grant = read;
                    session
                })
                .map_err(|error| api_error.insert(error).status)?
        } else if let Some(request) = &pull_request {
            pulls::authenticate(request, &envelope, &bytes[..envelope.consumed], profile)
                .map_err(|error| api_error.insert(error).status)?
        } else if let Some(request) = &discussion_request {
            discussions::authenticate(request, &envelope, &bytes[..envelope.consumed], profile)
                .map_err(|error| api_error.insert(error).status)?
        } else if let Some(request) = &issue_request {
            issues::authenticate(request, &envelope, &bytes[..envelope.consumed], profile)
                .map_err(|error| api_error.insert(error).status)?
        } else {
            authenticated_session(
                git_request.as_ref().ok_or(Status::BadRequest)?,
                &bytes[..envelope.consumed],
                profile,
            )?
        };
        let receive = git_request
            .as_ref()
            .filter(|request| request.operation == Operation::Rpc(Service::ReceivePack));
        let mutation = native_mutation || receive.is_some();
        // Stock Git sends a separate flush-only RPC before a large push.
        // Retain all authentication, framing and deadline checks for that
        // request, but spend a mutation slot only on a non-probe payload.
        let deferred_quota = receive
            .filter(|request| super::may_be_receive_probe(request.body))
            .map(|_| profile.quota.as_ref());
        if (default_branch_request.is_some()
            || graph_view_request.is_some()
            || protection_request.is_some()
            || queue_request.is_some()
            || source_request.is_some()
            || pull_request
                .as_ref()
                .is_some_and(|request| request.uses_read_quota())
            || discussion_request.is_some()
            || issue_request
                .as_ref()
                .is_some_and(|request| request.accepts_body()))
            && !mutation
        {
            let principal = session
                .authenticated_session()
                .ok_or(Status::Unauthorized)?
                .principal_id();
            profile
                .source_quota
                .evaluate(&principal)
                .map_err(|_| Status::RateLimited)?;
        } else if (mutation && deferred_quota.is_none())
            || pull_request
                .as_ref()
                .is_some_and(|request| request.accepts_body())
        {
            // Source and protection reads must not consume mutation or recovery quotas.
            let principal = session
                .authenticated_session()
                .ok_or(Status::Unauthorized)?
                .principal_id();
            profile
                .quota
                .evaluate(&principal)
                .map_err(|_| Status::RateLimited)?;
        }
        if envelope.expect_continue && envelope.version == HttpVersion::Http10 {
            return Err(Status::Expectation);
        }
        // Held until this connection's response is complete. A writer that
        // cannot be admitted within its own deadline was admitted to nothing,
        // so it is told to retry later rather than that its outcome is unknown.
        // A Git receive takes its admission inside the node instead, once its
        // upload is complete, so a slow pack upload holds no writer slot.
        let _writer = if native_mutation
            || queue_request
                .as_ref()
                .is_some_and(|request| request.accepts_body())
            || pull_request
                .as_ref()
                .is_some_and(|request| request.accepts_body())
        {
            Some(
                profile
                    .writers
                    .acquire(&admission_deadline)
                    .ok_or_else(|| {
                        rate_limited = Some(RateLimitedNotice::PushBusy {
                            code: "writer_capacity",
                            retry_after_secs: 60,
                        });
                        Status::RateLimited
                    })?,
            )
        } else {
            None
        };
        let initial = &bytes[envelope.consumed..];
        let body_not_allowed = default_branch_request
            .as_ref()
            .is_some_and(|request| !request.is_mutation())
            || protection_request
                .as_ref()
                .is_some_and(|request| !request.is_mutation())
            || queue_request
                .as_ref()
                .is_some_and(|request| !request.accepts_body())
            || pull_request
                .as_ref()
                .is_some_and(|request| !request.accepts_body())
            || issue_request
                .as_ref()
                .is_some_and(|request| !request.accepts_body())
            || discussion_request
                .as_ref()
                .is_some_and(|request| !request.accepts_body())
            || git_request
                .as_ref()
                .is_some_and(|request| matches!(request.operation, Operation::Discover(_)));
        if body_not_allowed && !initial.is_empty() {
            return Err(Status::BadRequest);
        }
        let is_cancelled = || {
            cancel
                .as_ref()
                .is_some_and(|flag| flag.load(Ordering::Acquire))
        };
        let node = profile
            .nodes
            .lease_with_cancel(&|| !admission_deadline.expired() && !is_cancelled())
            .map_err(|error| match error {
                crate::node_lanes::NodeLaneRefusal::Cancelled => Status::Timeout,
                other => {
                    eprintln!("Smart HTTP refused repository lease: {other}");
                    Status::Unavailable
                }
            })?;
        let result = (|| -> Result<(), Status> {
            if envelope.expect_continue {
                // No interim success before credentials, scopes, incarnation,
                // endpoint envelope policy and node intake have all passed.
                writer.inner.write_all(b"HTTP/1.1 100 Continue\r\n\r\n")?;
                writer.inner.flush()?;
            }
            let mut body = io::Cursor::new(initial).chain(&mut reader);
            if let Some(request) = &default_branch_request {
                let reply = default_branch::execute(
                    &node,
                    request,
                    &session,
                    envelope.body,
                    &mut body,
                    profile.http,
                    profile.maximum_response_bytes,
                    &admission_deadline,
                )
                .map_err(|error| api_error.insert(error).status)?;
                reply
                    .send(&mut writer, version)
                    .map_err(|_| Status::Unavailable)?;
            } else if let Some(request) = &graph_view_request {
                let reply = graph_views::execute(
                    &node,
                    request,
                    &session,
                    profile.maximum_response_bytes,
                    &admission_deadline,
                )
                .map_err(|error| api_error.insert(error).status)?;
                reply
                    .send(&mut writer, version)
                    .map_err(|_| Status::Unavailable)?;
            } else if let Some(request) = &protection_request {
                let reply = protection::execute(
                    &node,
                    request,
                    &session,
                    envelope.body,
                    &mut body,
                    profile.http,
                    profile.maximum_response_bytes,
                )
                .map_err(|error| api_error.insert(error).status)?;
                reply
                    .send(&mut writer, version)
                    .map_err(|_| Status::Unavailable)?;
            } else if let Some(request) = &queue_request {
                let reply = queues::execute(
                    &node,
                    request,
                    &session,
                    envelope.body,
                    &mut body,
                    profile.http,
                    profile.maximum_response_bytes,
                )
                .map_err(|error| api_error.insert(error).status)?;
                reply
                    .send(&mut writer, version)
                    .map_err(|_| Status::Unavailable)?;
            } else if let Some(request) = &source_request {
                if request.is_progressive() {
                    source::send_progressive(
                        &node,
                        &session,
                        source_read_grant.as_ref(),
                        envelope.body,
                        &mut body,
                        profile.http,
                        profile.maximum_response_bytes,
                        &admission_deadline,
                        &mut writer,
                        version,
                    )
                    .map_err(|error| api_error.insert(error).status)?;
                } else {
                    let reply = source::execute(
                        &node,
                        request,
                        &session,
                        source_read_grant.as_ref(),
                        writer.agent.as_ref(),
                        envelope.body,
                        &mut body,
                        profile.http,
                        profile.maximum_response_bytes,
                        &admission_deadline,
                    )
                    .map_err(|error| api_error.insert(error).status)?;
                    reply
                        .send(&mut writer, version)
                        .map_err(|_| Status::Unavailable)?;
                }
            } else if let Some(request) = &pull_request {
                let reply = pulls::execute(
                    &node,
                    request,
                    &session,
                    envelope.body,
                    &mut body,
                    profile.http,
                    profile.maximum_response_bytes,
                    &admission_deadline,
                )
                .map_err(|error| api_error.insert(error).status)?;
                reply
                    .send(&mut writer, version)
                    .map_err(|_| Status::Unavailable)?;
            } else if let Some(request) = &discussion_request {
                let reply = discussions::execute(
                    &node,
                    request,
                    &session,
                    envelope.body,
                    &mut body,
                    profile.http,
                    profile.maximum_response_bytes,
                )
                .map_err(|error| api_error.insert(error).status)?;
                reply
                    .send(&mut writer, version)
                    .map_err(|_| Status::Unavailable)?;
            } else if let Some(request) = &issue_request {
                let reply = issues::execute(
                    &node,
                    request,
                    &session,
                    envelope.body,
                    &mut body,
                    profile.http,
                    profile.maximum_response_bytes,
                )
                .map_err(|error| api_error.insert(error).status)?;
                reply
                    .send(&mut writer, version)
                    .map_err(|_| Status::Unavailable)?;
            } else {
                let request = git_request.as_ref().ok_or(Status::BadRequest)?;
                let git_result = (|| -> Result<(), NodeSmartHttpRefusal> {
                    let upload_liveness = |stream: &TcpStream| {
                        stream
                            .try_clone()
                            .map(upload_liveness::cancellation)
                            .map_err(|source| {
                                io_error("duplicate HTTP upload connection for liveness", source)
                            })
                    };
                    match request.operation {
                        Operation::Discover(service) => {
                            let discovery = match service {
                                Service::UploadPack => {
                                    let mut peer_live = upload_liveness(writer.inner.stream)?;
                                    let mut combined = || !is_cancelled() && peer_live();
                                    node.smart_http_upload_discovery_while(
                                        request,
                                        WireLimits::default(),
                                        &mut combined,
                                    )?
                                }
                                Service::ReceivePack => node.smart_http_receive_discovery_in(
                                    request,
                                    &session,
                                    WireLimits::default(),
                                )?,
                            };
                            writer
                                .write_all(discovery.head().as_bytes())
                                .map_err(|source| io_error("write HTTP discovery head", source))?;
                            writer
                                .write_all(discovery.body())
                                .map_err(|source| io_error("write HTTP discovery body", source))?;
                        }
                        Operation::Rpc(Service::UploadPack) => {
                            let mut peer_live = upload_liveness(writer.inner.stream)?;
                            let mut live = || !is_cancelled() && peer_live();
                            node.smart_http_upload_stream_in(
                                request,
                                &mut body,
                                WireLimits::default(),
                                profile.http,
                                profile.maximum_response_bytes,
                                &mut live,
                                &mut writer,
                            )?;
                        }
                        Operation::Rpc(Service::ReceivePack) => {
                            let mut live = || !is_cancelled();
                            let mut still_authorized = || {
                                receive_reauthorization(
                                    base_profile,
                                    &envelope,
                                    &bytes[..envelope.consumed],
                                    request,
                                    &session,
                                )
                            };
                            let outcome = node.smart_http_receive_body_in(
                                request,
                                &session,
                                super::ingress::BodyInput::Reader(&mut body),
                                profile.http,
                                fgit_admission::AdmissionLimits::default(),
                                super::ReceiveIntake {
                                    writers: Some(&profile.writers),
                                    deferred_quota,
                                    still_authorized: Some(&mut still_authorized),
                                },
                                &mut live,
                                &mut writer,
                            )?;
                            if !outcome.commands.is_empty()
                                && let Some(active_metrics) = metrics_ref
                            {
                                active_metrics.record_push_accepted();
                            }
                        }
                    }
                    Ok(())
                })();
                if let Err(NodeSmartHttpRefusal::ReceiveResponse { outcome, .. }) = &git_result {
                    for command in &outcome.commands {
                        eprintln!(
                            "Smart HTTP reply lost after canonical outcome for transaction {}; retry with the original Idempotency-Key",
                            command.tx_id
                        );
                    }
                } else if let Err(error) = &git_result
                    && request.operation == Operation::Rpc(Service::ReceivePack)
                {
                    if writer.started {
                        // A verdict on the received commands already reached
                        // the client as per-ref report-status (frankengit-87c7).
                        // Commands decided before another server took the head
                        // keep their own status there (frankengit-2i710).
                        let refused =
                            if matches!(error, NodeSmartHttpRefusal::ReceiveInterrupted(_)) {
                                "the undecided commands"
                            } else {
                                "every command"
                            };
                        eprintln!(
                            "Smart HTTP receive refused {refused} per ref: {}",
                            sanitize_operator_log_detail(error)
                        );
                    } else {
                        // The client sees only a status; the operator gets the
                        // typed cause, which separates contention from a fault.
                        eprintln!(
                            "Smart HTTP receive ended without a reported outcome: {}",
                            sanitize_operator_log_detail(error)
                        );
                    }
                } else if let Err(error) = &git_result
                    && request.operation.service() == Service::UploadPack
                {
                    // The client sees only a generic 503 status; log the typed
                    // cause so operators can distinguish budget, pack ceiling,
                    // cancellation, and storage refusals (frankengit-s1sk).
                    eprintln!(
                        "{}",
                        format_upload_error(request.operation, writer.started, error)
                    );
                }
                git_result.map_err(|error| {
                    if upload_unavailable.is_some() {
                        upload_unavailable = Some(UploadUnavailable::from_refusal(&error));
                    }
                    if let Some(notice) = RateLimitedNotice::from_refusal(&error) {
                        rate_limited = Some(notice);
                    }
                    Status::from(error)
                })?;
            }
            writer.flush().map_err(|_| Status::Unavailable)
        })();
        // Only a node whose response completed goes back to the pool; any
        // failure closes it, as every node was closed before pooling.
        let cleanup = if result.is_ok() {
            profile.nodes.restore(node)
        } else {
            node.shutdown()
        };
        if let Err(error) = cleanup {
            log_cleanup(&error);
            return Err(Status::Unavailable);
        }
        result
    })();
    // An absent repository is refused before its token is read. If only an
    // existing one said that the token has a wrong format, that would show that
    // it exists. The format is a fact about the request alone, so it is decided
    // here for every unauthorized answer alike (frankengit-nb52q).
    if let Some(malformed) = malformed_token
        && matches!(
            served,
            Err(Status::Unauthorized | Status::UnauthorizedMalformedToken)
        )
    {
        served = Err(if malformed {
            Status::UnauthorizedMalformedToken
        } else {
            Status::Unauthorized
        });
    }
    if !trusted_proxy_active
        && credential_presented
        && matches!(
            served,
            Err(Status::Unauthorized | Status::UnauthorizedMalformedToken)
        )
        && let Some(ip) = peer_ip
        && let Some(limiter) = auth_limiter
    {
        let now = Instant::now();
        if limiter.is_limited(ip, now) {
            served = Err(Status::RateLimited);
            if let Some(active_metrics) = metrics_ref {
                active_metrics.record_auth_rate_limited();
            }
        } else {
            let _ = limiter.record_failure(ip, now);
        }
    }
    if trusted_proxy_active && !proxy_logged {
        let (stage, outcome, refusal_cause) = match served {
            Ok(()) => ("auth", "pass", None),
            Err(Status::NotFound) => ("route", "refused", Some("route_not_found")),
            Err(Status::CrossSite) => ("route", "refused", Some("cross_site_refused")),
            Err(Status::Unauthorized | Status::UnauthorizedMalformedToken) => {
                ("auth", "refused", Some("unauthorized"))
            }
            Err(Status::Forbidden) => ("auth", "refused", Some("forbidden")),
            Err(Status::BadRequest) => ("route", "refused", Some("bad_request")),
            Err(status) => (
                "auth",
                "refused",
                metrics::RefusalCause::from_status(status).map(metrics::RefusalCause::as_label),
            ),
        };
        trusted_proxy::emit_decision_log(&trusted_proxy::DecisionLog {
            listener: local,
            peer_class: "in_range",
            stage,
            credential_check: proxy_credential_check,
            outcome,
            refusal_cause,
            forwarded: proxy_forwarded.as_ref(),
            elapsed_ms: req_started.elapsed().as_millis(),
        });
    }
    if let Some(active_metrics) = metrics_ref {
        match served {
            Ok(()) => active_metrics.record_request(service_class, metrics::RequestOutcome::Ok),
            Err(status) => {
                active_metrics.record_request(service_class, metrics::RequestOutcome::Refused);
                if !metrics_handled {
                    active_metrics.record_refusal(status);
                }
            }
        }
    }
    // FG-071 (normative invariant 17): quantize unauthorized refusals in
    // multi-repository catalog mode to a fixed, stateless timing floor so an
    // absent route failing in memory (~1 ms) is not trivially distinguishable
    // from an existing private repository failing after canonical token/access
    // authority checks (~3-6 ms). Strictly bounded by `admission_deadline`,
    // carries zero cross-tenant mutable state, never wakes dormant routes, and
    // adds zero latency to authorized responses.
    const CATALOG_UNAUTHORIZED_TIMING_FLOOR: Duration = Duration::from_millis(10);
    if routes.is_some()
        && matches!(
            served,
            Err(Status::Unauthorized | Status::UnauthorizedMalformedToken)
        )
        && !writer.started
        && let Some(remaining_floor) =
            CATALOG_UNAUTHORIZED_TIMING_FLOOR.checked_sub(req_started.elapsed())
        && let Ok(budget) = admission_deadline.remaining()
    {
        let pad = remaining_floor.min(budget);
        if !pad.is_zero() {
            std::thread::sleep(pad);
        }
    }
    if let Err(status) = served {
        // Never append a second response after any final response has started.
        // In particular, disconnect/cleanup never proves a mutation rolled back.
        if !writer.started {
            if recovery {
                let error =
                    recovery_error.unwrap_or_else(|| outcomes::ApiError::from_status(status));
                let _ = error.send(&mut writer, version);
            } else if native {
                let mut error = api_error
                    .unwrap_or_else(|| issues::ApiError::from_status(status, native_mutation));
                if let Some(notice) =
                    metrics_ref.and_then(|metrics| metrics.index_maintenance_notice(error.code))
                {
                    error = error.with_detail(notice);
                }
                if default_branch_api {
                    let _ = error.send_named_for_context(
                        &mut writer,
                        version,
                        "default_branch_error",
                        error_context,
                    );
                } else if protection_api {
                    let _ = error.send_named_for_context(
                        &mut writer,
                        version,
                        "protection_error",
                        error_context,
                    );
                } else if queue_api {
                    let _ = error.send_named_for_context(
                        &mut writer,
                        version,
                        "merge_queue_error",
                        error_context,
                    );
                } else if source_api {
                    let _ = error.send_named_for_context(
                        &mut writer,
                        version,
                        "source_error",
                        error_context,
                    );
                } else if pull_api {
                    let _ = error.send_named_for_context(
                        &mut writer,
                        version,
                        "pull_request_error",
                        error_context,
                    );
                } else if milestone_api {
                    let _ = error.send_named_for_context(
                        &mut writer,
                        version,
                        "milestone_error",
                        error_context,
                    );
                } else if discussion_api {
                    let _ = error.send_named_for_context(
                        &mut writer,
                        version,
                        "discussion_error",
                        error_context,
                    );
                } else {
                    let _ = error.send_for_context(&mut writer, version, error_context);
                }
            } else {
                let _ = write_error_with_notice(
                    &mut writer,
                    version,
                    status,
                    upload_unavailable,
                    rate_limited,
                );
            }
        }
    }
    if let Some(active_metrics) = metrics_ref {
        active_metrics.add_bytes_out(writer.agent_bytes);
    }
    drop(writer);
    drop(reader);
    let _ = output.shutdown(Shutdown::Write);
    let started = Instant::now();
    let mut remaining = 64 * 1024;
    let mut buffer = [0_u8; 1024];
    while remaining > 0
        && !cancel
            .as_ref()
            .is_some_and(|flag| flag.load(Ordering::Acquire))
    {
        let budget = Duration::from_secs(1).saturating_sub(started.elapsed());
        if budget.is_zero() || stream.set_read_timeout(Some(budget)).is_err() {
            break;
        }
        match stream.read(&mut buffer[..remaining.min(1024)]) {
            Ok(0) | Err(_) => break,
            Ok(count) => remaining -= count,
        }
    }
    served.is_ok()
}

fn log_cleanup(error: &NodeRefusal) {
    eprintln!("Smart HTTP child shutdown failed: {error}");
}

#[cfg(test)]
mod tests {
    mod agent_credentials;
    mod issue_search;
    mod overtaken_push;
    mod pull_search;
    mod queue_preparation;
    mod upload_unavailable;

    #[test]
    fn review_byte_line_counts_preserve_empty_final_and_binary_fragments() {
        let cases: &[(&[u8], usize)] = &[
            (b"", 0),
            (b"line", 1),
            (b"\n", 1),
            (b"\n\n", 2),
            (b"first\nlast", 2),
            (b"first\nlast\n", 2),
            (b"\r\n", 1),
            (b"bare\r", 1),
            (b"\0\xff\nmore", 2),
        ];
        for &(bytes, expected) in cases {
            assert_eq!(super::byte_line_count(bytes), expected, "{bytes:?}");
        }
    }

    use super::super::ingress::BodyInput;
    use super::*;
    use crate::HttpTrustedOriginRefusal;
    use fgit_crypto::sha256_digest;
    use fgit_types::{RepositoryId, TenantId};
    use fgit_wire::smart_http::BodyDecoder;
    use fgit_wire::smart_http::rpc::RpcProgress;
    use std::io::Cursor;

    #[test]
    fn the_writer_gate_admits_to_its_limit_and_times_out_without_a_permit() {
        let gate = WriterGate::new(2);
        let session = |seconds| {
            GitDaemonSessionDeadline::new(
                GitDaemonSessionTimeout::try_new(Duration::from_secs(seconds)).unwrap(),
                crate::GitDaemonSessionWorkScaling::FLAT,
            )
        };
        let live = session(60);
        let first = gate.acquire(&live).expect("first writer");
        let second = gate.acquire(&live).expect("second writer");
        // A third writer whose own deadline passes while it waits was
        // admitted to nothing: no permit, and the count is unchanged.
        let short = session(1);
        let started = Instant::now();
        assert!(gate.acquire(&short).is_none());
        assert!(started.elapsed() >= Duration::from_millis(900));
        assert_eq!(*gate.active.lock().unwrap(), 2);
        // Its permitted twin: a slot released while it waits admits it.
        let waiter = std::thread::scope(|scope| {
            let handle = scope.spawn(|| gate.acquire(&live));
            std::thread::sleep(Duration::from_millis(100));
            drop(first);
            handle.join().unwrap()
        });
        assert!(waiter.is_some());
        assert_eq!(
            *gate.active.lock().unwrap(),
            2,
            "second plus the admitted waiter"
        );
        drop((second, waiter));
        assert_eq!(*gate.active.lock().unwrap(), 0);
    }
    fn profile() -> Profile {
        Profile {
            config: NodeConfig::new(
                "unused".into(),
                TenantId::from_bytes([1; 16]),
                RepositoryId::from_bytes([2; 16]),
            ),
            route: b"/repo.git".to_vec(),
            credentials: CredentialSource::Static {
                digest: sha256_digest(&[b'a'; 64]),
                principal: PrincipalId::from_bytes([3; 16]),
            },
            services: RepositoryHttpServices::NONE
                .with(RepositoryHttpService::Receive, true)
                .with(RepositoryHttpService::Issues, false)
                .with(RepositoryHttpService::Outcomes, false)
                .with(RepositoryHttpService::Pulls, false)
                .with(RepositoryHttpService::Source, false),
            #[cfg(unix)]
            lfs: None,
            http: HttpLimits::default(),
            maximum_response_bytes: 1024,
            timeout: GitDaemonSessionTimeout::DEFAULT,
            quota: Arc::new(PushQuota::default()),
            outcome_quota: Arc::new(PushQuota::default()),
            source_quota: Arc::new(PushQuota::source_read_default()),
            writers: Arc::new(WriterGate::new(MAX_CONCURRENT_WRITERS)),
            nodes: Arc::new(NodeLanes::new(
                NodeConfig::new(
                    "unused".into(),
                    TenantId::from_bytes([1; 16]),
                    RepositoryId::from_bytes([2; 16]),
                ),
                1,
                "Smart HTTP",
            )),
            identity_nodes: None,
        }
    }
    fn head(extra: &str) -> Vec<u8> {
        format!("POST /repo.git/git-receive-pack HTTP/1.1\r\nHost: local\r\nContent-Type: application/x-git-receive-pack-request\r\nContent-Length: 4\r\n{extra}\r\n").into_bytes()
    }
    #[test]
    fn bearer_and_explicit_retry_identity_are_both_required() {
        let profile = profile();
        for extra in [
            String::new(),
            "X-Forwarded-User: trusted\r\nIdempotency-Key: k\r\n".to_owned(),
            format!(
                "Authorization: Bearer {}\r\nIdempotency-Key: k\r\n",
                "b".repeat(64)
            ),
        ] {
            let bytes = head(&extra);
            let request = parse_head(&bytes, profile.http).unwrap().unwrap();
            assert_eq!(
                authenticated_session(&request, &bytes, &profile),
                Err(Status::Unauthorized)
            );
        }
        let bytes = head(&format!("Authorization: Bearer {}\r\n", "a".repeat(64)));
        let request = parse_head(&bytes, profile.http).unwrap().unwrap();
        assert_eq!(
            authenticated_session(&request, &bytes, &profile),
            Err(Status::BadRequest)
        );
        let bytes = head(&format!(
            "Authorization: Bearer {}\r\nIdempotency-Key: stable-1\r\n",
            "a".repeat(64)
        ));
        let request = parse_head(&bytes, profile.http).unwrap().unwrap();
        assert!(authenticated_session(&request, &bytes, &profile).is_ok());
        let mut readonly = profile;
        readonly.services = readonly
            .services
            .with(RepositoryHttpService::Receive, false);
        assert_eq!(
            authenticated_session(&request, &bytes, &readonly),
            Err(Status::Forbidden)
        );
    }
    // RFC 4648 encoding of the fixture user-pass `git:` + 64 lowercase a's.
    const BASIC: &str = "Basic Z2l0OmFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWE=";

    #[test]
    fn basic_and_bearer_bind_the_same_principal_and_explicit_retry_key() {
        let profile = profile();
        let basic = head(&format!(
            "Authorization: {BASIC}\r\nIdempotency-Key: stable-1\r\n"
        ));
        let bearer = head(&format!(
            "Authorization: Bearer {}\r\nIdempotency-Key: stable-1\r\n",
            "a".repeat(64)
        ));
        let basic_request = parse_head(&basic, profile.http).unwrap().unwrap();
        let bearer_request = parse_head(&bearer, profile.http).unwrap().unwrap();
        let selected = authenticated_session(&basic_request, &basic, &profile).unwrap();
        assert_eq!(
            selected,
            authenticated_session(&bearer_request, &bearer, &profile).unwrap()
        );
        assert_eq!(
            selected.authenticated_session().unwrap().principal_id(),
            PrincipalId::from_bytes([3; 16])
        );
        let no_key = head(&format!("Authorization: {BASIC}\r\n"));
        let request = parse_head(&no_key, profile.http).unwrap().unwrap();
        assert_eq!(
            authenticated_session(&request, &no_key, &profile),
            Err(Status::BadRequest)
        );
        let mut readonly = profile.clone();
        readonly.services = readonly
            .services
            .with(RepositoryHttpService::Receive, false);
        assert_eq!(
            authenticated_session(&basic_request, &basic, &readonly),
            Err(Status::Forbidden)
        );
        let mut foreign = profile;
        foreign.route = b"/different.git".to_vec();
        assert_eq!(
            authenticated_session(&basic_request, &basic, &foreign),
            Err(Status::NotFound)
        );
    }

    #[test]
    fn credential_helper_discovery_needs_no_publication_key_or_write_permission() {
        let mut profile = profile();
        profile.services = profile.services.with(RepositoryHttpService::Receive, false);
        let bytes = format!("GET /repo.git/info/refs?service=git-upload-pack HTTP/1.1\r\nHost: local\r\nAuthorization: {BASIC}\r\n\r\n").into_bytes();
        let request = parse_head(&bytes, profile.http).unwrap().unwrap();
        let selected = authenticated_session(&request, &bytes, &profile).unwrap();
        assert_eq!(
            selected.authenticated_session().unwrap().principal_id(),
            PrincipalId::from_bytes([3; 16])
        );
        assert_eq!(retry_key(&bytes).unwrap(), None);
    }

    #[test]
    fn only_unauthorized_responses_offer_both_credential_challenges() {
        for (version, prefix) in [
            (HttpVersion::Http10, "HTTP/1.0"),
            (HttpVersion::Http11, "HTTP/1.1"),
        ] {
            for status in [Status::Unauthorized, Status::Forbidden, Status::Unavailable] {
                let mut response = Vec::new();
                write_error(&mut response, version, status, None).unwrap();
                let response = String::from_utf8(response).unwrap();
                let (headers, body) = response.split_once("\r\n\r\n").unwrap();
                assert!(headers.starts_with(&format!("{prefix} {}", status.line())));
                assert!(headers.contains(&format!("Content-Length: {}\r\n", body.len())));
                assert!(headers.contains("Cache-Control: no-store"));
                assert!(!response.contains(BASIC));
                if status == Status::Unauthorized {
                    assert!(headers.contains(
                        "WWW-Authenticate: Basic realm=\"frankengit\", charset=\"UTF-8\""
                    ));
                    assert!(headers.contains("WWW-Authenticate: Bearer realm=\"frankengit\""));
                    assert_eq!(headers.matches("WWW-Authenticate:").count(), 2);
                    assert!(
                        headers.find("WWW-Authenticate: Basic")
                            < headers.find("WWW-Authenticate: Bearer")
                    );
                } else {
                    assert!(!headers.contains("WWW-Authenticate:"));
                }
                if status == Status::Unavailable {
                    assert!(body.contains("a push may already be committed"));
                }
            }
        }
    }

    #[test]
    fn duplicate_or_hop_by_hop_retry_identity_is_refused() {
        for extra in [
            "Idempotency-Key: a\r\nidempotency-key: b\r\n",
            "Idempotency-Key: a\r\nConnection: Idempotency-Key\r\n",
            "Idempotency-Key: \r\n",
        ] {
            assert_eq!(retry_key(&head(extra)), Err(Status::BadRequest));
        }
        assert_eq!(
            retry_key(&head("Idempotency-Key: a\r\n")).unwrap(),
            Some(b"a".as_slice())
        );
    }
    fn decoded_body(
        reader: &mut impl Read,
        initial: &[u8],
        request: &RequestHead<'_>,
        limits: HttpLimits,
    ) -> Result<u64, Status> {
        let mut decoder = BodyDecoder::new(request.body, limits)?;
        let mut reader = Cursor::new(initial).chain(reader);
        BodyInput::Reader(&mut reader)
            .consume(&mut || true, |bytes, _| -> Result<_, RpcError> {
                let mut consumed = 0;
                while consumed < bytes.len() && !decoder.is_complete() {
                    consumed += decoder.push(&bytes[consumed..])?.consumed;
                }
                Ok(RpcProgress {
                    consumed,
                    body_complete: decoder.is_complete(),
                    decoded_body_bytes: decoder.decoded_bytes(),
                })
            })
            .map_err(Status::from)
    }
    #[test]
    fn bodies_finish_at_framing_without_waiting_for_socket_eof() {
        struct NoMoreReads;
        impl Read for NoMoreReads {
            fn read(&mut self, _: &mut [u8]) -> io::Result<usize> {
                panic!("complete body must not wait for EOF")
            }
        }
        let bytes = head("");
        let request = parse_head(&bytes, HttpLimits::default()).unwrap().unwrap();
        assert_eq!(
            decoded_body(&mut NoMoreReads, b"0000", &request, HttpLimits::default()).unwrap(),
            4
        );
        assert_eq!(
            decoded_body(
                &mut NoMoreReads,
                b"0000NEXT",
                &request,
                HttpLimits::default()
            ),
            Err(Status::BadRequest)
        );
        assert_eq!(
            decoded_body(
                &mut Cursor::new(b""),
                b"000",
                &request,
                HttpLimits::default()
            ),
            Err(Status::BadRequest)
        );
    }
    #[test]
    fn chunked_intake_rejects_trailers_and_overflow() {
        let bytes = String::from_utf8(head(""))
            .unwrap()
            .replace("Content-Length: 4", "Transfer-Encoding: chunked");
        let request = parse_head(bytes.as_bytes(), HttpLimits::default())
            .unwrap()
            .unwrap();
        let body = b"2\r\n00\r\n2\r\n00\r\n0\r\n\r\n";
        assert_eq!(
            decoded_body(&mut Cursor::new(body), b"", &request, HttpLimits::default()).unwrap(),
            4
        );
        assert_eq!(
            decoded_body(
                &mut Cursor::new(b"0\r\nX: y\r\n\r\n"),
                b"",
                &request,
                HttpLimits::default()
            ),
            Err(Status::BadRequest)
        );
        let limits = HttpLimits {
            max_body_bytes: 3,
            ..HttpLimits::default()
        };
        assert_eq!(
            decoded_body(&mut Cursor::new(body), b"", &request, limits),
            Err(Status::TooLarge)
        );
    }
    #[test]
    fn final_refusal_is_self_delimiting_and_contains_no_request_text() {
        let mut response = Vec::new();
        write_error(
            &mut response,
            HttpVersion::Http11,
            Status::Unauthorized,
            None,
        )
        .unwrap();
        let response = String::from_utf8(response).unwrap();
        let (head, body) = response.split_once("\r\n\r\n").unwrap();
        assert!(head.starts_with("HTTP/1.1 401"));
        assert!(head.contains(&format!("Content-Length: {}", body.len())));
        assert!(head.contains("WWW-Authenticate: Bearer"));
        assert!(!response.contains(&"a".repeat(64)));
    }

    /// Every refused cross-site shape has a near-identical permitted twin
    /// (frankengit-root-doctrine-x2mv.4.31).
    #[test]
    fn cross_site_state_changes_are_refused_and_their_same_origin_twins_are_not() {
        let refuses = |local: Option<SocketAddr>, method: &str, host: &str, headers: &str| {
            let bytes = format!(
                "{method} /repo.git/api/v1/issues/1/open HTTP/1.1\r\nHost: {host}\r\n{headers}\r\n"
            );
            let envelope = head::parse(bytes.as_bytes(), HttpLimits::default())
                .unwrap()
                .unwrap();
            refuses_cross_site(&envelope, local, None)
        };
        let local = Some(SocketAddr::from(([127, 0, 0, 1], 8123)));
        let own = "127.0.0.1:8123";
        for (method, host, headers) in [
            ("POST", own, "Origin: http://evil.example\r\n"),
            ("POST", own, "Origin: http://127.0.0.1:8124\r\n"),
            ("POST", own, "Origin: https://127.0.0.1:8123\r\n"),
            (
                "POST",
                own,
                "Origin: http://127.0.0.1:8123.evil.example\r\n",
            ),
            (
                "POST",
                own,
                "Origin: http://127.0.0.1.evil.example:8123\r\n",
            ),
            ("POST", own, "Origin: http://localhost:81234\r\n"),
            ("POST", own, "Origin: null\r\n"),
            ("POST", own, "Origin: null\r\nSec-Fetch-Site: none\r\n"),
            ("POST", own, "Sec-Fetch-Site: cross-site\r\n"),
            ("POST", own, "Sec-Fetch-Site: same-site\r\n"),
            (
                "POST",
                own,
                "Origin: http://127.0.0.1:8123\r\nSec-Fetch-Site: cross-site\r\n",
            ),
            // DNS rebinding: the browser's same-origin is the attacker's name.
            (
                "POST",
                "evil.example:8123",
                "Origin: null\r\nSec-Fetch-Site: same-origin\r\n",
            ),
            (
                "POST",
                "evil.example:8123",
                "Origin: http://evil.example:8123\r\nSec-Fetch-Site: same-origin\r\n",
            ),
            ("PUT", own, "Origin: http://evil.example\r\n"),
            ("DELETE", own, "Sec-Fetch-Site: cross-site\r\n"),
        ] {
            assert!(
                refuses(local, method, host, headers),
                "{method} {host} {headers}"
            );
        }
        for (method, host, headers) in [
            ("POST", own, "Origin: http://127.0.0.1:8123\r\n"),
            ("POST", own, "Origin: http://localhost:8123\r\n"),
            ("POST", own, "Origin: http://LocalHost:8123\r\n"),
            (
                "POST",
                own,
                "Origin: http://127.0.0.1:8123\r\nSec-Fetch-Site: same-origin\r\n",
            ),
            // The shell's history client: mode same-origin under no-referrer.
            (
                "POST",
                own,
                "Origin: null\r\nSec-Fetch-Site: same-origin\r\n",
            ),
            (
                "POST",
                "localhost:8123",
                "Origin: null\r\nSec-Fetch-Site: same-origin\r\n",
            ),
            ("POST", own, "Sec-Fetch-Site: none\r\n"),
            // Stock Git, curl and other non-browser clients.
            ("POST", own, ""),
            ("POST", "evil.example", ""),
            // Reads are not refused here; they authenticate per route.
            (
                "GET",
                own,
                "Origin: http://evil.example\r\nSec-Fetch-Site: cross-site\r\n",
            ),
            ("HEAD", own, "Sec-Fetch-Site: cross-site\r\n"),
        ] {
            assert!(
                !refuses(local, method, host, headers),
                "{method} {host} {headers}"
            );
        }
        let v6 = Some(SocketAddr::from(([0, 0, 0, 0, 0, 0, 0, 1], 8123)));
        assert!(!refuses(
            v6,
            "POST",
            "[::1]:8123",
            "Origin: http://[::1]:8123\r\n"
        ));
        assert!(!refuses(
            v6,
            "POST",
            "[::1]:8123",
            "Origin: http://localhost:8123\r\n"
        ));
        assert!(refuses(
            v6,
            "POST",
            "[::1]:8123",
            "Origin: http://127.0.0.1:8123\r\n"
        ));
        let default_port = Some(SocketAddr::from(([127, 0, 0, 1], 80)));
        for origin in [
            "http://127.0.0.1",
            "http://localhost",
            "http://127.0.0.1:80",
        ] {
            let headers = format!("Origin: {origin}\r\n");
            assert!(
                !refuses(default_port, "POST", "127.0.0.1", &headers),
                "{origin}"
            );
        }
        assert!(refuses(
            default_port,
            "POST",
            "127.0.0.1",
            "Origin: http://127.0.0.1:8123\r\n"
        ));
        // Only a loopback listener answers to `localhost`.
        let routable = Some(SocketAddr::from(([10, 1, 2, 3], 8123)));
        assert!(refuses(
            routable,
            "POST",
            own,
            "Origin: http://localhost:8123\r\n"
        ));
        assert!(!refuses(
            routable,
            "POST",
            own,
            "Origin: http://10.1.2.3:8123\r\n"
        ));
        // An unknown local address names no origin, so any Origin is refused.
        assert!(refuses(
            None,
            "POST",
            own,
            "Origin: http://127.0.0.1:8123\r\n"
        ));
        assert!(!refuses(None, "POST", own, ""));
    }

    #[cfg(unix)]
    #[test]
    fn tus_method_override_cannot_bypass_the_cross_site_upload_guard() {
        let local = Some(SocketAddr::from(([127, 0, 0, 1], 8123)));
        let refuses = |method: &str, target: &str, overrides: &str, origin: &str| {
            let bytes = format!(
                "{method} {target} HTTP/1.1\r\nHost: 127.0.0.1:8123\r\nOrigin: {origin}\r\n{overrides}\r\n"
            );
            let envelope = head::parse(bytes.as_bytes(), HttpLimits::default())
                .unwrap()
                .unwrap();
            refuses_cross_site(&envelope, local, None)
        };
        let tus = format!("/repo.git/info/lfs/objects/{}/12/tus", "a".repeat(64));
        for method in ["GET", "HEAD", "POST", "PATCH"] {
            assert!(refuses(
                method,
                &tus,
                "X-HTTP-Method-Override: PATCH\r\n",
                "https://evil.example",
            ));
            assert!(!refuses(
                method,
                &tus,
                "X-HTTP-Method-Override: PATCH\r\n",
                "http://127.0.0.1:8123",
            ));
        }
        assert!(refuses(
            "HEAD",
            &tus,
            "X-HTTP-Method-Override: HEAD\r\nX-HTTP-Method-Override: PATCH\r\n",
            "https://evil.example",
        ));
        assert!(!refuses("HEAD", &tus, "", "https://evil.example"));
        assert!(!refuses(
            "GET",
            "/repo.git/info/refs?service=git-upload-pack",
            "X-HTTP-Method-Override: PATCH\r\n",
            "https://evil.example",
        ));
    }

    /// An external TLS terminator's public origin is accepted only when the
    /// operator names it, and only exactly (frankengit-root-doctrine-x2mv.4.31).
    #[test]
    fn a_trusted_origin_admits_exactly_that_origin_and_nothing_wider() {
        let trusted = HttpTrustedOrigin::try_new("https://git.example.com").unwrap();
        let local = Some(SocketAddr::from(([127, 0, 0, 1], 8123)));
        let refuses = |trusted: Option<&HttpTrustedOrigin>, host: &str, headers: &str| {
            let bytes = format!(
                "POST /repo.git/api/v1/issues/1/open HTTP/1.1\r\nHost: {host}\r\n{headers}\r\n"
            );
            let envelope = head::parse(bytes.as_bytes(), HttpLimits::default())
                .unwrap()
                .unwrap();
            refuses_cross_site(&envelope, local, trusted)
        };
        let proxied = "Origin: https://git.example.com\r\nSec-Fetch-Site: same-origin\r\n";
        assert!(!refuses(Some(&trusted), "git.example.com", proxied));
        assert!(refuses(None, "git.example.com", proxied));
        // The same host over another scheme or port, or a sibling host, is not it.
        for origin in [
            "http://git.example.com",
            "https://git.example.com:8443",
            "https://evil.git.example.com",
            "https://git.example.com.evil.example",
        ] {
            let headers = format!("Origin: {origin}\r\n");
            assert!(
                refuses(Some(&trusted), "git.example.com", &headers),
                "{origin}"
            );
        }
        // The shell's opaque-origin clients behind the terminator: Host names it.
        let opaque = "Origin: null\r\nSec-Fetch-Site: same-origin\r\n";
        assert!(!refuses(Some(&trusted), "git.example.com", opaque));
        assert!(refuses(Some(&trusted), "evil.example", opaque));
        assert!(refuses(None, "git.example.com", opaque));
        // The listener's own origins stay accepted beside it.
        assert!(!refuses(
            Some(&trusted),
            "127.0.0.1:8123",
            "Origin: http://127.0.0.1:8123\r\n"
        ));
    }

    #[test]
    fn trusted_origins_are_exact_browser_serializations() {
        for accepted in [
            "https://git.example.com",
            "http://git.example.com:8080",
            "https://git.example.com:8443",
            "http://127.0.0.1:9000",
            "https://[::1]:8443",
            "https://[2001:db8::1]",
        ] {
            let origin = HttpTrustedOrigin::try_new(accepted).unwrap();
            assert_eq!(origin.as_str(), accepted);
        }
        assert_eq!(
            HttpTrustedOrigin::try_new("https://[::1]:8443")
                .unwrap()
                .authority(),
            "[::1]:8443"
        );
        for refused in [
            "",
            "git.example.com",
            "ftp://git.example.com",
            "https://",
            "https://Git.Example.com",
            "https://git.example.com/",
            "https://git.example.com/path",
            "https://git.example.com?x",
            "https://user@git.example.com",
            "https://git.example.com:443",
            "http://git.example.com:80",
            "https://git.example.com:",
            "https://git.example.com:0",
            "https://git.example.com:08443",
            "https://git.example.com:65536",
            "https://git.example.com:84:43",
            "https://.git.example.com",
            "https://git.example.com.",
            "https://[::1",
            "https://[]",
            "https://[::1]x",
            "https://[::g]",
            "null",
        ] {
            assert_eq!(
                HttpTrustedOrigin::try_new(refused),
                Err(HttpTrustedOriginRefusal),
                "{refused}"
            );
        }
    }

    #[test]
    fn cross_site_refusal_is_a_typed_self_delimiting_403() {
        let mut response = Vec::new();
        write_error(&mut response, HttpVersion::Http11, Status::CrossSite, None).unwrap();
        let response = String::from_utf8(response).unwrap();
        let (head, body) = response.split_once("\r\n\r\n").unwrap();
        assert!(head.starts_with("HTTP/1.1 403 Forbidden\r\n"));
        assert!(head.contains(&format!("Content-Length: {}", body.len())));
        assert!(!head.contains("WWW-Authenticate"));
        assert!(body.starts_with("cross-site request refused"));
    }

    /// The native API never takes an ambient (browser-cached) Basic credential;
    /// only an explicit Bearer header reaches its credential lookup.
    #[test]
    fn native_routes_take_only_bearer_credentials() {
        for accepted in ["Bearer abc", "bearer abc", "BEARER abc"] {
            assert_eq!(bearer_only(Some(accepted)), Some(accepted));
        }
        for refused in [
            "Basic Z2l0OmFhYQ==",
            "basic Z2l0OmFhYQ==",
            "Bearerabc",
            "Digest x",
        ] {
            assert_eq!(bearer_only(Some(refused)), None, "{refused}");
        }
        assert_eq!(bearer_only(None), None);
    }

    #[test]
    fn trusted_proxy_forwarded_origin_controls_browser_origin_checks_and_403_has_no_auth_challenge()
    {
        let local = Some(SocketAddr::from(([10, 0, 1, 10], 8443)));
        let bytes = concat!(
            "POST /repo.git/api/v1/issues HTTP/1.1\r\n",
            "Host: 10.0.1.10:8443\r\n",
            "Origin: https://git.example.com\r\n",
            "X-Forwarded-User: forged-admin\r\n",
            "\r\n",
        );
        let envelope = head::parse(bytes.as_bytes(), HttpLimits::default())
            .unwrap()
            .unwrap();
        // Without a verified proxy ForwardedOrigin (e.g. failed proxy check or
        // loopback mode), the external Origin is refused.
        assert!(refuses_cross_site_with_forwarded(
            &envelope, local, None, None
        ));

        // With a verified ForwardedOrigin matching scheme+host, Origin is accepted.
        let verified = trusted_proxy::ForwardedOrigin {
            proto: "https",
            host: Some("git.example.com".to_owned()),
        };
        assert!(!refuses_cross_site_with_forwarded(
            &envelope,
            local,
            None,
            Some(&verified),
        ));

        // Scheme mismatch or host mismatch stays refused.
        let wrong_proto = trusted_proxy::ForwardedOrigin {
            proto: "http",
            host: Some("git.example.com".to_owned()),
        };
        assert!(refuses_cross_site_with_forwarded(
            &envelope,
            local,
            None,
            Some(&wrong_proto),
        ));
        let wrong_host = trusted_proxy::ForwardedOrigin {
            proto: "https",
            host: Some("other.example.com".to_owned()),
        };
        assert!(refuses_cross_site_with_forwarded(
            &envelope,
            local,
            None,
            Some(&wrong_host),
        ));

        // ProxyAuthRefused emits non-disclosing 403 without WWW-Authenticate.
        let mut response = Vec::new();
        write_error(
            &mut response,
            HttpVersion::Http11,
            Status::ProxyAuthRefused,
            None,
        )
        .unwrap();
        let response = String::from_utf8(response).unwrap();
        let (head, body) = response.split_once("\r\n\r\n").unwrap();
        assert!(head.starts_with("HTTP/1.1 403 Forbidden\r\n"));
        assert!(!head.contains("WWW-Authenticate"));
        assert!(body.starts_with("trusted-proxy request refused"));
    }

    #[test]
    fn unauthorized_preserves_body_while_malformed_token_names_accepted_formats() {
        let mut unknown = Vec::new();
        write_error(
            &mut unknown,
            HttpVersion::Http11,
            Status::Unauthorized,
            None,
        )
        .unwrap();
        let unknown = String::from_utf8(unknown).unwrap();
        let (unknown_head, unknown_body) = unknown.split_once("\r\n\r\n").unwrap();
        assert!(unknown_head.starts_with("HTTP/1.1 401 Unauthorized\r\n"));
        assert!(unknown_head.contains("WWW-Authenticate: Bearer realm=\"frankengit\""));
        assert_eq!(unknown_body, "Smart HTTP request refused\n");

        let mut malformed = Vec::new();
        write_error(
            &mut malformed,
            HttpVersion::Http11,
            Status::UnauthorizedMalformedToken,
            None,
        )
        .unwrap();
        let malformed = String::from_utf8(malformed).unwrap();
        let (malformed_head, malformed_body) = malformed.split_once("\r\n\r\n").unwrap();
        assert!(malformed_head.starts_with("HTTP/1.1 401 Unauthorized\r\n"));
        assert!(malformed_head.contains("WWW-Authenticate: Bearer realm=\"frankengit\""));
        assert!(malformed_body.contains("64 lowercase hexadecimal characters"));
        assert!(malformed_body.contains("fg_pat_<64 lowercase hex>"));
        assert!(malformed_body.contains("fgagent_<64 lowercase hex>"));
    }
}
