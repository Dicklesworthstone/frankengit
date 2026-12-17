//! Read-only MCP tool `frankengit_graph_view` exposing typed, position-bound
//! graph intelligence views (`GRAPH-002..009`) under the source-read grant.
//!
//! Enforces pre-disclosure canonical repository authorization, hidden-ref
//! filtering, bounded vertex/edge limits, exact `expected_head` snapshot
//! pinning, and cryptographic `fgit-graph` decision witnesses (zero floats).
//! Graph views never mutate state and never grant authority.

use super::super::json::{self, Object, Value, object, text};
use super::super::protocol::{MAX_RESPONSE, Tool, ToolError};
use super::{NodeTools, head, mutations as common, require_fields, string};
use fgit_node::graph_views::{
    DEFAULT_GRAPH_VIEW_MAX_EDGES, DEFAULT_GRAPH_VIEW_MAX_NODES, GraphLimits, GraphViewKind,
    GraphViewRefusal, GraphViewRequest, HARD_GRAPH_VIEW_MAX_EDGES, HARD_GRAPH_VIEW_MAX_NODES,
};

pub(super) const READ: &str = "frankengit_graph_view";

const VIEW_PATTERN: &str = "^(graph-002|graph-003|graph-004|graph-005|graph-006|graph-007|graph-008|graph-009|GRAPH-002|GRAPH-003|GRAPH-004|GRAPH-005|GRAPH-006|GRAPH-007|GRAPH-008|GRAPH-009|object-closure|decision-lineage|symbol-impact|review-ownership|build-provenance|agent-coordination|placement-repair|change-risk)$";

pub(super) fn read_tool() -> Tool {
    let mut properties = Object::new();
    properties.insert(
        "view".into(),
        object([
            ("type", text("string")),
            ("maxLength", json::number(32)),
            ("pattern", text(VIEW_PATTERN)),
            (
                "description",
                text("Registered typed graph view slug: graph-002 through graph-009."),
            ),
        ]),
    );
    properties.insert(
        "expected_head".into(),
        object([
            ("type", text("string")),
            ("maxLength", json::number(140)),
            (
                "description",
                text("Optional exact current snapshot_token. A mismatch refuses; this does not select a historical snapshot."),
            ),
        ]),
    );
    properties.insert(
        "changed_path".into(),
        object([
            ("type", text("string")),
            ("maxLength", json::number(512)),
            (
                "description",
                text("Optional relative repository path scoping graph-004 impact or graph-005 reviewer suggestions."),
            ),
        ]),
    );
    properties.insert(
        "max_nodes".into(),
        object([
            ("type", text("integer")),
            ("minimum", json::number(1)),
            (
                "maximum",
                json::number(u64::from(HARD_GRAPH_VIEW_MAX_NODES)),
            ),
            (
                "description",
                text("Optional upper bound on materialized vertices (1..=4096, default 2048)."),
            ),
        ]),
    );
    properties.insert(
        "max_edges".into(),
        object([
            ("type", text("integer")),
            ("minimum", json::number(1)),
            (
                "maximum",
                json::number(u64::from(HARD_GRAPH_VIEW_MAX_EDGES)),
            ),
            (
                "description",
                text("Optional upper bound on materialized edges (1..=65536, default 16384)."),
            ),
        ]),
    );
    Tool {
        name: READ,
        description: "Read one registered typed graph intelligence view (graph-002 through graph-009: object closure, decision lineage, symbol impact, review ownership, build provenance, agent coordination, placement repair, or change risk) pinned to one authenticated RepositoryAuthorityHead under the source-read grant. Enforces pre-disclosure access checks, hidden-ref filtering, bounded vertex/edge budgets, and zero-float cryptographic decision witnesses. Graph views are strictly read-only and never grant authority.",
        schema: common::input_schema(properties, &["view"]),
    }
}

fn parse_bound(args: &Object, name: &str, default: u32, max: u32) -> Result<u32, ToolError> {
    let Some(raw) = args.get(name) else {
        return Ok(default);
    };
    let n = raw.unsigned().ok_or(ToolError::invalid("invalid_limit"))?;
    if n == 0 || n > u64::from(max) {
        return Err(ToolError::invalid("invalid_limit"));
    }
    Ok(n as u32)
}

pub(super) fn read(backend: &NodeTools, args: &Object) -> Result<Value, ToolError> {
    if !backend.options.reads.source() {
        return Err(ToolError::invalid("tool_not_granted"));
    }
    if backend.options.agent_token_file.is_some() {
        super::agent::check_operation(backend, fgit_identity::agent::SOURCE_READ)?;
    }
    require_fields(
        args,
        &[
            "view",
            "expected_head",
            "changed_path",
            "max_nodes",
            "max_edges",
        ],
    )?;
    let view_raw = string(args, "view")?.ok_or(ToolError::invalid("invalid_graph_view"))?;
    let view = GraphViewKind::parse(view_raw).ok_or(ToolError::invalid("invalid_graph_view"))?;
    let expected_head = head(args, 0)?;
    let changed_paths: Vec<String> = string(args, "changed_path")?
        .map(|p| vec![p.to_owned()])
        .unwrap_or_default();
    let max_nodes = parse_bound(
        args,
        "max_nodes",
        DEFAULT_GRAPH_VIEW_MAX_NODES,
        HARD_GRAPH_VIEW_MAX_NODES,
    )?;
    let max_edges = parse_bound(
        args,
        "max_edges",
        DEFAULT_GRAPH_VIEW_MAX_EDGES,
        HARD_GRAPH_VIEW_MAX_EDGES,
    )?;

    // For sponsored agent credentials, canonical repository access is governed
    // by the sponsoring principal (deprovisioning of BOTH agent and sponsor was
    // already enforced during `super::agent::check_operation`).
    let principal = backend
        .agent
        .as_ref()
        .and_then(|profile| profile.request.as_ref())
        .and_then(|req| {
            req.authenticated_session()
                .authenticated_session()
                .map(|session| match session.authentication() {
                    fgit_admission::evidence::AdmissionAuthentication::AgentCredential(witness) => {
                        witness.sponsor()
                    }
                    _ => session.principal_id(),
                })
        })
        .or(backend.options.principal);

    let mut query = GraphViewRequest::new(view, principal)
        .with_limits(GraphLimits {
            nodes: max_nodes,
            edges: max_edges,
        })
        .with_changed_paths(changed_paths);
    if let Some(expected) = expected_head {
        query = query.with_expected_head(expected);
    }

    let request = backend.command_context();
    let report = backend
        .node
        .runtime()
        .block_on(backend.node.read_graph_view_in(&request, &query))
        .map_err(map_refusal)?;

    let json_bytes = report.to_json();
    let limits = json::Limits {
        input: MAX_RESPONSE,
        depth: 16,
        nodes: 131_072,
        items: 16_384,
        string: 16_384,
    };
    let parsed = json::parse_with(json_bytes.as_bytes(), limits)
        .map_err(|_| ToolError::failed("resource_limit"))?;
    let Value::Object(body) = parsed else {
        return Err(ToolError::failed("graph_view_unavailable"));
    };

    let mut result = backend.header(report.authority_head);
    result.insert("schema_version".into(), json::number(1));
    for (k, v) in body {
        result.entry(k).or_insert(v);
    }
    Ok(Value::Object(result))
}

fn map_refusal(err: GraphViewRefusal) -> ToolError {
    match err {
        GraphViewRefusal::Unauthorized => ToolError::invalid("unauthorized"),
        GraphViewRefusal::StaleAuthorityHead { .. } => ToolError::failed("snapshot_moved"),
        GraphViewRefusal::InvalidRequest(_) => ToolError::invalid("invalid_limit"),
        GraphViewRefusal::ResourceLimit { .. } => ToolError::failed("resource_limit"),
        GraphViewRefusal::Cancelled => ToolError::failed("read_cancelled"),
        GraphViewRefusal::Cell(_)
        | GraphViewRefusal::AuthorityUnavailable(_)
        | GraphViewRefusal::Graph(_) => ToolError::failed("graph_view_unavailable"),
    }
}
