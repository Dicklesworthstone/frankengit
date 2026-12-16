//! Read-only Smart HTTP endpoint for typed graph views (`GRAPH-002..009`):
//! `GET <repository_route>/api/v1/graph/views/<view>[?expected_head=<id>&changed_path=<path>&max_nodes=<n>&max_edges=<n>]`
//! (`frankengit-fg064-context-routing-6hmx.1`, `frankengit-root-doctrine-x2mv.4.64`).
//!
//! Enforces authenticated source-read scope and pre-disclosure canonical repository
//! authorization BEFORE reading or disclosing any graph node, edge, label, or
//! witness. Graph responses are strictly read-only and never grant authority.

use std::time::Duration;

use fgit_authority::IdempotencyKey;
use fgit_graph::GraphLimits;
use fgit_types::RepositoryAuthorityHeadId;
use fgit_wire::smart_http::{BodyFraming, head::Envelope};
use fgit_wire::visibility::RefVisibility;

use super::issues::{ApiError, Reply};
use super::{Profile, Status, retry_key};
use crate::graph_views::{
    DEFAULT_GRAPH_VIEW_MAX_EDGES, DEFAULT_GRAPH_VIEW_MAX_NODES, GraphViewKind, GraphViewRefusal,
    GraphViewRequest, HARD_GRAPH_VIEW_MAX_EDGES, HARD_GRAPH_VIEW_MAX_NODES, parse_graph_head_id,
};
use crate::smart_http::drive_request_while;
use crate::{GitDaemonSessionDeadline, LoopbackReceiveSession, OneNode};

pub(super) const ROUTE_PREFIX: &str = "/api/v1/graph/views/";
const MAX_REPLY_BYTES: usize = 2 * 1024 * 1024;

#[derive(Clone, Debug, Eq, PartialEq)]
pub(super) struct Request<'a> {
    pub(super) repository_route: &'a str,
    pub(super) view: GraphViewKind,
    pub(super) expected_head: Option<RepositoryAuthorityHeadId>,
    pub(super) limits: GraphLimits,
    pub(super) changed_paths: Vec<String>,
}

pub(super) fn is_route(target: &str) -> bool {
    target
        .split('?')
        .next()
        .is_some_and(|path| path.contains(ROUTE_PREFIX))
}

impl<'a> Request<'a> {
    pub(super) fn parse(envelope: &Envelope<'a>) -> Result<Self, ApiError> {
        let (path, query) = envelope
            .target
            .split_once('?')
            .unwrap_or((envelope.target, ""));
        let Some((repository_route, view_slug)) = path.rsplit_once(ROUTE_PREFIX) else {
            return Err(ApiError::not_found());
        };
        if repository_route.is_empty() || !repository_route.starts_with('/') {
            return Err(ApiError::not_found());
        }
        if envelope.method != "GET" {
            return Err(ApiError::new(Status::Method, "method_not_allowed"));
        }
        if !matches!(
            envelope.body,
            BodyFraming::Empty | BodyFraming::ContentLength(0)
        ) {
            return Err(ApiError::bad("body_not_allowed"));
        }
        if view_slug.is_empty() || view_slug.contains('/') {
            return Err(ApiError::not_found());
        }
        let Some(view) = GraphViewKind::parse(view_slug) else {
            return Err(ApiError::new(Status::NotFound, "unknown_graph_view"));
        };
        let mut expected_head = None;
        let mut max_nodes = DEFAULT_GRAPH_VIEW_MAX_NODES;
        let mut max_edges = DEFAULT_GRAPH_VIEW_MAX_EDGES;
        let mut saw_expected = false;
        let mut saw_nodes = false;
        let mut saw_edges = false;
        let mut changed_paths: Vec<String> = Vec::new();

        if !query.is_empty() {
            for pair in query.split('&') {
                let Some((key, value)) = pair.split_once('=') else {
                    return Err(ApiError::bad("invalid_query_parameter"));
                };
                match key {
                    "expected_head" => {
                        if saw_expected {
                            return Err(ApiError::bad("duplicate_expected_head"));
                        }
                        saw_expected = true;
                        expected_head = Some(parse_head_id(value)?);
                    }
                    "max_nodes" => {
                        if saw_nodes {
                            return Err(ApiError::bad("duplicate_max_nodes"));
                        }
                        saw_nodes = true;
                        let parsed = value
                            .parse::<u32>()
                            .map_err(|_| ApiError::bad("invalid_max_nodes"))?;
                        if parsed == 0 || parsed > HARD_GRAPH_VIEW_MAX_NODES {
                            return Err(ApiError::bad("max_nodes_out_of_range"));
                        }
                        max_nodes = parsed;
                    }
                    "max_edges" => {
                        if saw_edges {
                            return Err(ApiError::bad("duplicate_max_edges"));
                        }
                        saw_edges = true;
                        let parsed = value
                            .parse::<u32>()
                            .map_err(|_| ApiError::bad("invalid_max_edges"))?;
                        if parsed == 0 || parsed > HARD_GRAPH_VIEW_MAX_EDGES {
                            return Err(ApiError::bad("max_edges_out_of_range"));
                        }
                        max_edges = parsed;
                    }
                    "changed_path" => {
                        if changed_paths.len() >= 32 {
                            return Err(ApiError::bad("too_many_changed_paths"));
                        }
                        let decoded = decode_query_value(value, "invalid_changed_path")?;
                        changed_paths.push(decoded);
                    }
                    _ => return Err(ApiError::bad("unknown_query_parameter")),
                }
            }
        }

        Ok(Self {
            repository_route,
            view,
            expected_head,
            limits: GraphLimits {
                nodes: max_nodes,
                edges: max_edges,
            },
            changed_paths,
        })
    }
}

fn decode_query_value(raw: &str, err_code: &'static str) -> Result<String, ApiError> {
    let bytes = raw.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            if i + 2 >= bytes.len() {
                return Err(ApiError::bad(err_code));
            }
            let hex =
                std::str::from_utf8(&bytes[i + 1..i + 3]).map_err(|_| ApiError::bad(err_code))?;
            let val = u8::from_str_radix(hex, 16).map_err(|_| ApiError::bad(err_code))?;
            out.push(val);
            i += 3;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8(out).map_err(|_| ApiError::bad(err_code))
}

fn parse_head_id(raw: &str) -> Result<RepositoryAuthorityHeadId, ApiError> {
    let decoded = decode_query_value(raw, "invalid_expected_head")?;
    parse_graph_head_id(&decoded).map_err(|_| ApiError::bad("invalid_expected_head"))
}

pub(super) fn authenticate(
    request: &Request<'_>,
    envelope: &Envelope<'_>,
    raw_head: &[u8],
    profile: &Profile,
) -> Result<LoopbackReceiveSession, ApiError> {
    let grant = profile
        .credentials
        .authenticate_head(super::bearer_only(envelope.authorization()), raw_head)
        .map_err(|error| ApiError::from_status(Status::from(error), false))?;
    if request.repository_route.as_bytes() != profile.route {
        return Err(ApiError::not_found());
    }
    if !(profile.allow_source() && grant.permits_source_read()) {
        return Err(ApiError::new(Status::Forbidden, "forbidden"));
    }
    if retry_key(raw_head)
        .map_err(|_| ApiError::bad("invalid_idempotency_key"))?
        .is_some()
    {
        return Err(ApiError::bad("idempotency_key_not_allowed"));
    }
    Ok(grant.session(
        IdempotencyKey::new(b"graph-view-read-no-publication".to_vec())
            .map_err(|_| ApiError::bad("invalid_idempotency_key"))?,
    ))
}

pub(super) fn execute(
    node: &OneNode,
    request: &Request<'_>,
    session: &LoopbackReceiveSession,
    maximum_response: u64,
    deadline: &GitDaemonSessionDeadline,
) -> Result<Reply, ApiError> {
    let auth_session = session
        .authenticated_session()
        .ok_or_else(|| ApiError::new(Status::Unauthorized, "unauthorized"))?;
    // For sponsored agent credentials, canonical repository access is governed
    // by the sponsoring human/organisation principal (deprovisioning of BOTH
    // agent and sponsor was already enforced during `agent::authenticate`).
    let principal = match auth_session.authentication() {
        fgit_admission::evidence::AdmissionAuthentication::AgentCredential(witness) => {
            witness.sponsor()
        }
        _ => auth_session.principal_id(),
    };
    if deadline.expired() {
        return Err(ApiError::from_status(Status::Timeout, false));
    }
    let context =
        node.session_request_context_with_timeout(deadline.remaining().unwrap_or(Duration::ZERO));
    let mut live = || !deadline.expired() && context.is_live();
    let maximum = usize::try_from(maximum_response)
        .unwrap_or(usize::MAX)
        .min(MAX_REPLY_BYTES);

    let mut graph_request = GraphViewRequest::new(request.view, Some(principal))
        .with_visibility(RefVisibility::new())
        .with_limits(request.limits)
        .with_changed_paths(request.changed_paths.clone());
    if let Some(expected_head) = request.expected_head {
        graph_request = graph_request.with_expected_head(expected_head);
    }

    let report = drive_request_while(
        node,
        &context,
        node.read_graph_view_in(&context, &graph_request),
        &mut live,
    )
    .map_err(map_refusal)?;
    let mut body = report.to_json();
    body.push('\n');
    if body.len() > maximum {
        return Err(ApiError::too_large());
    }
    if !live() {
        return Err(ApiError::from_status(Status::Timeout, false));
    }
    Ok(Reply {
        status: Status::Success,
        body,
        terminal: None,
    })
}

fn map_refusal(err: GraphViewRefusal) -> ApiError {
    match err {
        GraphViewRefusal::Unauthorized => ApiError::new(Status::Forbidden, "forbidden"),
        GraphViewRefusal::StaleAuthorityHead { .. } => {
            ApiError::new(Status::Conflict, "source_snapshot_moved")
        }
        GraphViewRefusal::InvalidRequest(_) => ApiError::bad("invalid_graph_view_request"),
        GraphViewRefusal::ResourceLimit { .. } => {
            ApiError::new(Status::TooLarge, "resource_budget_exceeded")
        }
        GraphViewRefusal::Cancelled => ApiError::from_status(Status::Timeout, false),
        GraphViewRefusal::Cell(_)
        | GraphViewRefusal::AuthorityUnavailable(_)
        | GraphViewRefusal::Graph(_) => {
            ApiError::new(Status::Unavailable, "graph_view_unavailable")
        }
    }
}
