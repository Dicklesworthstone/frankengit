//! Authenticated read-only model-free Initial retrieval. This route composes
//! existing persisted content/path/symbol readers; it does not build indexes.
use super::super::issues::{
    ApiError, parse_decimal, parse_form, parse_snapshot, quote, ref_fields,
};
use super::super::ref_field::required_reference;
use super::indexed::{activation, append, check, positive, read_route, token, unhex};
use super::request::Selection;
use super::{
    GitDaemonSessionDeadline, GitDaemonSessionWorkScaling, JsonReply, LoopbackReceiveSession,
    NodeWorkspaceRefusal, OneNode, Status, drive_request_while, read_form,
};
use crate::source_retrieval::authorization::{InitialAuthorization, SourceReadContext};
use crate::source_retrieval::context::ContextLimits;
use crate::source_retrieval::context::refinement::{
    DEFAULT_REFINE_BUDGET_MS, LiveRefinementOptions, LiveRefinementResult, MAX_CELF_TOKEN_BUDGET,
    MAX_REFINE_BUDGET_MS, RefineMode, render_live_refinement_json,
};
use crate::source_retrieval::{
    Checkpoints, InitialLimits, InitialQuery, InitialReport, PROFILE, RetrievalError,
    SymbolChannel, SymbolPolicy, SymbolUnavailable,
};
use fgit_forge::source_symbols::SymbolMatchMode;
use fgit_graph::lexical::{LexicalQueryLimits, LexicalReadLimits, LexicalTokenProfile};
use fgit_graph::refinement::AllowAllAuthorizer;
use fgit_treefs::TreePath;
use fgit_types::{GitHashAlgorithm, GitOid};
use fgit_wire::smart_http::{BodyFraming, HttpLimits, head::Envelope};
use std::collections::BTreeMap;
use std::io::Read;

mod agent;
mod context;
mod view;
pub use agent::source_agent_context_json;
use view::InitialView;

pub(super) mod progressive_http;

#[derive(Debug, Eq, PartialEq)]
enum RetrievalKind {
    Initial,
    Context,
    Agent,
    Progressive,
}

#[derive(Debug)]
pub(super) struct Request<'a> {
    pub repository_route: &'a str,
    kind: RetrievalKind,
}
impl<'a> Request<'a> {
    pub(super) fn is_progressive(&self) -> bool {
        self.kind == RetrievalKind::Progressive
    }

    pub(super) fn parse(head: &Envelope<'a>) -> Result<Option<Self>, ApiError> {
        for (path, kind) in [
            ("/api/v1/source/agent-context", RetrievalKind::Agent),
            ("/api/v1/source/context-initial", RetrievalKind::Context),
            ("/api/v1/source/search-initial", RetrievalKind::Initial),
            (
                "/api/v1/source/search-progressive",
                RetrievalKind::Progressive,
            ),
        ] {
            if let Some(repository_route) = read_route(head, path)? {
                return Ok(Some(Self {
                    repository_route,
                    kind,
                }));
            }
        }
        Ok(None)
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum IndexSource {
    Exact,
    Current,
}
impl IndexSource {
    fn parse(value: Option<&str>) -> Result<Self, ApiError> {
        match value {
            None => Ok(Self::Exact),
            Some("current-native-v1") => Ok(Self::Current),
            _ => Err(ApiError::bad("unsupported_index_source")),
        }
    }
}

struct Command {
    index_source: IndexSource,
    selection: Selection,
    query: InitialQuery,
    checkpoints: Checkpoints,
    limits: InitialLimits,
    refinement: Option<LiveRefinementOptions>,
}

pub(super) fn parse_live_refinement_fields(
    fields: &mut BTreeMap<String, String>,
) -> Result<Option<LiveRefinementOptions>, ApiError> {
    let raw_mode = fields.remove("refine_mode");
    let raw_budget = fields.remove("refine_budget_ms");
    let raw_celf = fields.remove("celf_token_budget");
    if raw_mode.is_none() && raw_budget.is_none() && raw_celf.is_none() {
        return Ok(None);
    }
    let mode = match raw_mode.as_deref() {
        None => RefineMode::Hybrid,
        Some(text) => {
            RefineMode::parse(text).ok_or_else(|| ApiError::bad("invalid_refine_mode"))?
        }
    };
    let refine_budget_ms = match raw_budget {
        None => DEFAULT_REFINE_BUDGET_MS,
        Some(raw) => {
            let parsed =
                parse_decimal(&raw).map_err(|_| ApiError::bad("invalid_refine_budget_ms"))?;
            if parsed > MAX_REFINE_BUDGET_MS {
                return Err(ApiError::bad("invalid_refine_budget_ms"));
            }
            parsed
        }
    };
    let celf_token_budget = match raw_celf {
        None => None,
        Some(raw) => {
            let parsed =
                parse_decimal(&raw).map_err(|_| ApiError::bad("invalid_celf_token_budget"))?;
            if parsed == 0 || parsed > MAX_CELF_TOKEN_BUDGET {
                return Err(ApiError::bad("invalid_celf_token_budget"));
            }
            Some(parsed)
        }
    };
    Ok(Some(LiveRefinementOptions {
        mode,
        refine_budget_ms,
        celf_token_budget,
        ..LiveRefinementOptions::default()
    }))
}

fn take(fields: &mut BTreeMap<String, String>, name: &str) -> Result<String, ApiError> {
    fields
        .remove(name)
        .ok_or_else(|| ApiError::bad("missing_initial_field"))
}
fn command(bytes: &[u8], format: GitHashAlgorithm) -> Result<Command, ApiError> {
    command_fields(parse_form(bytes, 196)?, format)
}
fn command_fields(
    parsed: Vec<(String, String)>,
    format: GitHashAlgorithm,
) -> Result<Command, ApiError> {
    if parsed.len() > 196 {
        return Err(ApiError::too_large());
    }
    let mut fields = BTreeMap::new();
    let (mut terms, mut prefixes, mut kinds) = (Vec::new(), Vec::new(), Vec::new());
    for (name, value) in parsed {
        match name.as_str() {
            "term_hex" => {
                if terms.len() == 32 {
                    return Err(ApiError::too_large());
                }
                terms.push(unhex(&value, 128)?);
                continue;
            }
            "path_prefix_hex" => {
                if prefixes.len() == 128 {
                    return Err(ApiError::too_large());
                }
                let p = unhex(&value, 4096)?;
                TreePath::parse_default(&p).map_err(|_| ApiError::bad("invalid_search_scope"))?;
                prefixes.push(p);
                continue;
            }
            "symbol_kind" => {
                if kinds.len() == 8 {
                    return Err(ApiError::bad("too_many_symbol_kinds"));
                }
                kinds.push(super::symbols::kind(&value)?);
                continue;
            }
            "object_format"
            | "index_source"
            | "token_profile"
            | "ref"
            | "ref_hex"
            | "expected_head"
            | "expected_commit"
            | "symbol_name_hex"
            | "symbol_match"
            | "symbol_policy"
            | "minimum_lexical_token"
            | "minimum_lexical_number"
            | "minimum_symbol_token"
            | "minimum_symbol_number"
            | "max_results_per_channel"
            | "max_work"
            | "max_payload_bytes"
            | "max_result_bytes"
            | "refine_mode"
            | "refine_budget_ms"
            | "celf_token_budget" => {}
            _ => return Err(ApiError::bad("unknown_initial_field")),
        }
        if fields.insert(name, value).is_some() {
            return Err(ApiError::bad("duplicate_field"));
        }
    }
    if take(&mut fields, "object_format")? != format.as_str() {
        return Err(ApiError::bad("object_format_mismatch"));
    }
    let reference = required_reference(&mut fields, "ref", "ref_hex", "missing_initial_field")?;
    if !reference.as_bytes().starts_with(b"refs/") {
        return Err(ApiError::bad("invalid_ref"));
    }
    let index_source = IndexSource::parse(fields.remove("index_source").as_deref())?;
    let expected_head = fields
        .remove("expected_head")
        .map(|s| parse_snapshot(&s))
        .transpose()?;
    let expected_commit = fields
        .remove("expected_commit")
        .map(|s| {
            if unhex(&s, format.digest_len())?.len() != format.digest_len() {
                return Err(ApiError::bad("invalid_expected_commit"));
            }
            let id = GitOid::from_hex(format, &s)
                .map_err(|_| ApiError::bad("invalid_expected_commit"))?;
            if id.is_zero() {
                return Err(ApiError::bad("invalid_expected_commit"));
            }
            Ok(id)
        })
        .transpose()?;
    let checkpoints = Checkpoints {
        lexical: activation(
            &mut fields,
            "minimum_lexical_token",
            "minimum_lexical_number",
        )?,
        symbols: activation(&mut fields, "minimum_symbol_token", "minimum_symbol_number")?,
    };
    let token_profile = match fields.remove("token_profile").as_deref() {
        None | Some("ascii-word-postings-v1") => LexicalTokenProfile::AsciiWordV1,
        Some("unicode-word-postings-v1") => LexicalTokenProfile::UnicodeWordV1,
        _ => return Err(ApiError::bad("unsupported_token_profile")),
    };
    let mut query = InitialQuery::new_with_profile(token_profile, &terms, &prefixes)
        .map_err(|_| ApiError::bad("invalid_initial_query"))?;
    match fields.remove("symbol_name_hex") {
        None => {
            if fields.contains_key("symbol_match")
                || fields.contains_key("symbol_policy")
                || !kinds.is_empty()
                || checkpoints.symbols.is_some()
            {
                return Err(ApiError::bad("symbol_options_without_name"));
            }
        }
        Some(name) => {
            let name = unhex(&name, 128)?;
            let mode = match fields.remove("symbol_match").as_deref().unwrap_or("exact") {
                "exact" => SymbolMatchMode::Exact,
                "prefix" => SymbolMatchMode::Prefix,
                _ => return Err(ApiError::bad("unsupported_symbol_match")),
            };
            let policy = match fields
                .remove("symbol_policy")
                .as_deref()
                .unwrap_or("optional")
            {
                "optional" => SymbolPolicy::Optional,
                "required" => SymbolPolicy::Required,
                _ => return Err(ApiError::bad("unsupported_symbol_policy")),
            };
            query = query
                .with_symbols(&name, mode, &kinds, policy)
                .map_err(|_| ApiError::bad("invalid_symbol_query"))?;
        }
    }
    let defaults = InitialLimits::default();
    let limits = InitialLimits {
        max_results_per_channel: positive(
            &mut fields,
            "max_results_per_channel",
            defaults.max_results_per_channel as u64,
            1024,
        )? as usize,
        max_work: positive(
            &mut fields,
            "max_work",
            defaults.max_work,
            defaults.max_work,
        )?,
        max_payload_bytes: positive(
            &mut fields,
            "max_payload_bytes",
            defaults.max_payload_bytes as u64,
            defaults.max_payload_bytes as u64,
        )? as usize,
        max_result_bytes: positive(
            &mut fields,
            "max_result_bytes",
            defaults.max_result_bytes as u64,
            defaults.max_result_bytes as u64,
        )? as usize,
    };
    limits
        .validate(&query)
        .map_err(|_| ApiError::bad("invalid_initial_limits"))?;
    let refinement = parse_live_refinement_fields(&mut fields)?;
    if !fields.is_empty() {
        return Err(ApiError::bad("unused_initial_field"));
    }
    Ok(Command {
        index_source,
        selection: Selection {
            reference,
            expected_head,
            expected_commit,
        },
        query,
        checkpoints,
        limits,
        refinement,
    })
}

fn failure(error: RetrievalError) -> ApiError {
    match error {
        RetrievalError::Source(error) => super::indexed::failure(error),
        RetrievalError::Symbols(error) => super::symbols::indexed::refusal(error),
        RetrievalError::Invalid(_) => ApiError::bad("invalid_initial_query"),
        RetrievalError::Limit(_) => ApiError::too_large(),
        RetrievalError::MixedSource => ApiError::new(Status::Conflict, "source_snapshot_mismatch"),
        RetrievalError::MixedGeneration => {
            ApiError::new(Status::Conflict, "index_generation_mismatch")
        }
    }
}
// Request shapes have already been checked before these operations. Invalid
// generated evidence is unavailable, while cancellation/resource/source errors
// retain the existing read contract instead of being flattened to HTTP 503.
fn evidence_failure(error: RetrievalError) -> ApiError {
    match error {
        RetrievalError::Invalid(_) => ApiError::unavailable(),
        other => failure(other),
    }
}
pub(super) fn execute(
    node: &OneNode,
    request: &Request<'_>,
    session: &LoopbackReceiveSession,
    read: &SourceReadContext,
    framing: BodyFraming,
    reader: &mut impl Read,
    http: HttpLimits,
    maximum: u64,
) -> Result<JsonReply, ApiError> {
    if session.authenticated_session().is_none() {
        return Err(ApiError::new(Status::Unauthorized, "unauthorized"));
    }
    if request.is_progressive() {
        return Err(ApiError::bad("streaming_response_required"));
    }
    if request.kind == RetrievalKind::Agent {
        return agent::execute(node, read, framing, reader, http, maximum);
    }
    if request.kind == RetrievalKind::Context {
        return context::execute(node, session, read, framing, reader, http, maximum);
    }
    let command = command(&read_form(reader, framing, http)?, node.object_format)?;
    Ok(JsonReply {
        status: Status::Success,
        body: run(
            node,
            read,
            &command,
            usize::try_from(maximum).unwrap_or(usize::MAX),
        )?,
        terminal: None,
    })
}

/// The Initial (`hydrate == false`) or context-hydrated read behind HTTP
/// `search-initial` / `context-initial`, for an in-process host such as
/// `fg mcp`. `fields` are those routes' form pairs without `object_format`,
/// which the node supplies. The grammar, validation, single request deadline
/// and JSON document are the routes' own; there is no HTTP framing and no
/// credential check: the caller must first enforce its explicit host read gate
/// and supply that node-bound SourceReadContext. The context is retained before
/// index I/O and labels are bound once after native source selection. Labels
/// are response evidence, never reusable read permission or signed proofs.
/// Errors are the routes' stable refusal codes.
pub fn source_retrieval_json(
    node: &OneNode,
    read: &SourceReadContext,
    fields: Vec<(String, String)>,
    hydrate: bool,
    maximum: usize,
) -> Result<String, &'static str> {
    let fields = source_fields(node, read, fields)?;
    let result = if hydrate {
        context::command_fields(fields, node.object_format)
            .and_then(|command| context::run(node, read, &command, maximum))
    } else {
        command_fields(fields, node.object_format)
            .and_then(|command| run(node, read, &command, maximum))
    };
    result.map_err(|error| error.code)
}

fn source_fields(
    node: &OneNode,
    read: &SourceReadContext,
    mut fields: Vec<(String, String)>,
) -> Result<Vec<(String, String)>, &'static str> {
    read.check_node(node)
        .map_err(|_| "source_read_context_mismatch")?;
    if fields.iter().any(|(name, _)| name == "object_format") {
        return Err("unknown_initial_field");
    }
    fields.push(("object_format".into(), node.object_format.as_str().into()));
    Ok(fields)
}

fn run(
    node: &OneNode,
    read: &SourceReadContext,
    command: &Command,
    maximum: usize,
) -> Result<String, ApiError> {
    read.check_node(node)
        .map_err(|_| ApiError::new(Status::Forbidden, "source_read_context_mismatch"))?;
    let deadline = GitDaemonSessionDeadline::new(
        node.git_daemon_session_timeout,
        GitDaemonSessionWorkScaling::FLAT,
    );
    let context = read.request_context(node, &deadline);
    let mut live = || !deadline.expired() && read.is_live();
    if command.index_source == IndexSource::Current {
        let report = drive_request_while(
            node,
            &context,
            node.search_source_initial_revalidated_local_in(
                &context,
                read,
                &command.selection.reference,
                command.selection.expected_head,
                command.selection.expected_commit,
                &command.checkpoints,
                &command.query,
                command.limits,
            ),
            &mut live,
        )
        .map_err(evidence_failure)?;
        let live_refinement = match command.refinement {
            Some(ref_opts) => Some(
                node.execute_live_revalidated_refinement_in(
                    read,
                    &report,
                    command.query.content().terms(),
                    ContextLimits::default(),
                    ref_opts,
                    &AllowAllAuthorizer,
                    None,
                    &mut |_| !live(),
                )
                .map_err(evidence_failure)?,
            ),
            None => None,
        };
        return render_view_with_refinement(
            node,
            read,
            command,
            InitialView::Current(&report),
            report.authorization(),
            live_refinement.as_ref(),
            maximum,
            &mut live,
        );
    }
    let report = drive_request_while(
        node,
        &context,
        node.search_source_initial_local_in(
            &context,
            read,
            &command.selection.reference,
            command.selection.expected_head,
            command.selection.expected_commit,
            &command.checkpoints,
            &command.query,
            command.limits,
        ),
        &mut live,
    )
    .map_err(evidence_failure)?;
    let live_refinement = match command.refinement {
        Some(ref_opts) => Some(
            node.execute_live_source_refinement_in(
                read,
                &report,
                command.query.content().terms(),
                ContextLimits::default(),
                ref_opts,
                &AllowAllAuthorizer,
                None,
                &mut |_| !live(),
            )
            .map_err(evidence_failure)?,
        ),
        None => None,
    };
    render_view_with_refinement(
        node,
        read,
        command,
        InitialView::Exact(&report),
        report.authorization(),
        live_refinement.as_ref(),
        maximum,
        &mut live,
    )
}

fn generation_json(value: &fgit_graph::GenerationActivation) -> String {
    format!(
        "{{\"index_token\":{},\"index_number\":{}}}",
        quote(&token(value.generation_id.as_internal_object_id())),
        value.authority_generation.get()
    )
}
fn render(
    node: &OneNode,
    read: &SourceReadContext,
    command: &Command,
    report: &InitialReport,
    labels: &InitialAuthorization,
    maximum: usize,
    live: &mut impl FnMut() -> bool,
) -> Result<String, ApiError> {
    render_view(
        node,
        read,
        command,
        InitialView::Exact(report),
        labels,
        maximum,
        live,
    )
}

fn render_view(
    node: &OneNode,
    read: &SourceReadContext,
    command: &Command,
    report: InitialView<'_>,
    labels: &InitialAuthorization,
    maximum: usize,
    live: &mut impl FnMut() -> bool,
) -> Result<String, ApiError> {
    render_view_with_refinement(node, read, command, report, labels, None, maximum, live)
}

fn render_view_with_refinement(
    node: &OneNode,
    read: &SourceReadContext,
    command: &Command,
    report: InitialView<'_>,
    labels: &InitialAuthorization,
    live_refinement: Option<&LiveRefinementResult>,
    maximum: usize,
    live: &mut impl FnMut() -> bool,
) -> Result<String, ApiError> {
    check(live)?;
    if !report.matches(command.index_source) {
        return Err(ApiError::unavailable());
    }
    report
        .validate_labels(read, labels, &mut || {
            if live() {
                Ok(())
            } else {
                Err(RetrievalError::Source(NodeWorkspaceRefusal::Cancelled {
                    exhaustion: None,
                }))
            }
        })
        .map_err(evidence_failure)?;
    let source = report.source();
    let count = command.query.channels();
    let work = |i| crate::source_retrieval::share(command.limits.max_work, count, i);
    let bytes = |i| {
        crate::source_retrieval::share(command.limits.max_payload_bytes as u64, count, i) as usize
    };
    let lex = |i| {
        (
            LexicalQueryLimits {
                max_results: command.limits.max_results_per_channel,
                max_work: work(i),
            },
            LexicalReadLimits {
                max_payload_bytes: bytes(i),
                ..Default::default()
            },
        )
    };
    let descriptor = format!(
        "{{\"profile\":{},\"host\":{},\"principal\":{},\"scope\":\"whole-repository\",\"binding\":{},\"reusable_capability\":false}}",
        quote(crate::source_retrieval::authorization::PROFILE),
        quote(labels.host()),
        labels
            .principal()
            .map_or_else(|| "null".into(), |p| quote(&p.to_string())),
        quote(&super::indexed::hex(labels.binding()))
    );
    let semantic_refinement_active =
        live_refinement.is_some_and(|refinement| refinement.semantic_refinement);
    let mut out = String::new();
    append(
        &mut out,
        &format!(
            concat!(
                "{{\"type\":\"source_search_initial\",\"schema_version\":{},\"profile\":{},",
                "\"phase\":\"Initial\",\"streaming\":false,\"semantic_refinement\":{},\"read_only\":true,",
                "\"transaction_created\":false,\"source_blobs_read\":0,\"source_bytes_read\":0,\"complete\":{},",
                "\"tenant_id\":{},\"repository_id\":{},\"repository_incarnation\":{},\"object_format\":{},{},",
                "\"snapshot_token\":{},\"source_rcr\":{},\"source_commit\":{},\"root_tree\":{},",
                "\"generation_vector\":{{\"lexical\":{},\"symbols\":{}}},",
                "\"max_results_per_channel\":{},\"max_work\":{},\"max_payload_bytes\":{},\"max_result_bytes\":{},",
                "\"retained_result_bytes\":{},\"completed_payload_bytes_read\":{},\"completed_work_units\":{},\"authorization\":{},"
            ),
            if command.query.content().token_profile() == LexicalTokenProfile::UnicodeWordV1 {
                2
            } else {
                1
            },
            quote(report.profile()),
            semantic_refinement_active,
            report.complete(),
            quote(&source.namespace.tenant.to_string()),
            quote(&source.namespace.repository.to_string()),
            quote(&source.namespace.incarnation.to_string()),
            quote(source.namespace.object_format.as_str()),
            ref_fields("ref", &source.reference),
            quote(&token(source.source_head.as_internal_object_id())),
            quote(&source.source_rcr.to_string()),
            quote(&source.commit.to_string()),
            quote(&source.tree.to_string()),
            generation_json(&report.generations().lexical),
            report
                .generations()
                .symbols
                .as_ref()
                .map_or_else(|| "null".into(), generation_json),
            command.limits.max_results_per_channel,
            command.limits.max_work,
            command.limits.max_payload_bytes,
            command.limits.max_result_bytes,
            report.result_bytes(),
            report.completed_payload_bytes_read(),
            report.completed_work_units(),
            descriptor
        ),
        maximum,
    )?;
    report.append_provenance(&mut out, maximum, live)?;
    if command.query.content().token_profile() == LexicalTokenProfile::UnicodeWordV1 {
        append(
            &mut out,
            &format!(
                "\"token_profile\":{},",
                quote(command.query.content().token_profile().as_str())
            ),
            maximum,
        )?;
    }
    append(&mut out, "\"content\":", maximum)?;
    let content = super::indexed::render_initial(
        node,
        report.content(),
        labels.lexical(fgit_graph::lexical::LexicalChannel::Content),
        command.query.content(),
        lex(0),
        maximum
            .min(super::output::MAX_REPLY_BYTES)
            .saturating_sub(out.len()),
        live,
    )?;
    append(&mut out, &content, maximum)?;
    append(&mut out, ",\"path\":", maximum)?;
    let path = super::indexed::render_initial(
        node,
        report.path(),
        labels.lexical(fgit_graph::lexical::LexicalChannel::Path),
        command.query.path(),
        lex(1),
        maximum
            .min(super::output::MAX_REPLY_BYTES)
            .saturating_sub(out.len()),
        live,
    )?;
    append(&mut out, &path, maximum)?;
    append(&mut out, ",\"symbols\":", maximum)?;
    match report.symbols() {
        SymbolChannel::NotRequested => append(&mut out, "{\"state\":\"not_requested\"}", maximum)?,
        SymbolChannel::Unavailable(reason) => append(
            &mut out,
            &format!(
                "{{\"state\":\"unavailable\",\"reason\":{},\"result\":null}}",
                quote(match reason {
                    SymbolUnavailable::Uninitialized => "uninitialized",
                    SymbolUnavailable::Stale => "stale",
                })
            ),
            maximum,
        )?,
        SymbolChannel::Available(symbols) => {
            let (query, _) = command.query.symbols().ok_or_else(ApiError::unavailable)?;
            append(&mut out, "{\"state\":\"available\",\"result\":", maximum)?;
            let rendered = super::symbols::indexed::render_initial(
                node,
                symbols,
                labels.symbols(),
                query,
                (command.limits.max_results_per_channel, bytes(2)),
                maximum
                    .min(super::output::MAX_REPLY_BYTES)
                    .saturating_sub(out.len()),
                live,
            )?;
            append(&mut out, &rendered, maximum)?;
            append(&mut out, "}", maximum)?;
        }
    }
    if let Some(refinement) = live_refinement {
        append(&mut out, ",\"refinement\":", maximum)?;
        let rendered = render_live_refinement_json(refinement);
        append(&mut out, &rendered, maximum)?;
    }
    append(&mut out, "}", maximum)?;
    check(live)?;
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn byte_exact_reference_forms_preserve_combined_retrieval_selection() {
        for source in ["", "&index_source=current-native-v1"] {
            super::super::reference_tests::assert_forms(
                |bytes, format| command(bytes, format).map(|command| command.selection),
                &format!("term_hex=5468696e67{source}"),
                "missing_initial_field",
            );
        }
    }
    const BASE: &str = "object_format=sha1&ref=refs/heads/main&term_hex=5468696e67";
    #[test]
    fn output_evidence_refusals_preserve_timeout_and_resource_contracts() {
        let stopped = evidence_failure(RetrievalError::Source(NodeWorkspaceRefusal::Cancelled {
            exhaustion: None,
        }));
        assert_eq!(stopped.status, Status::Timeout);
        assert_eq!(stopped.code, "request_timeout");
        assert!(!stopped.outcome_unknown);
        let invalid = evidence_failure(RetrievalError::Invalid("result authorization label"));
        assert_eq!(invalid.status, Status::Unavailable);
        assert_eq!(invalid.code, "repository_unavailable");
        assert!(!invalid.outcome_unknown);
        // The same Invalid classification at the request parser remains a
        // caller error; generated evidence must not be blamed on the caller.
        assert_eq!(
            failure(RetrievalError::Invalid("query")).status,
            Status::BadRequest
        );
        assert_eq!(
            evidence_failure(RetrievalError::Limit("labels")).status,
            Status::TooLarge
        );
        assert_eq!(
            evidence_failure(RetrievalError::MixedSource).status,
            Status::Conflict
        );
    }
    #[test]
    fn index_source_is_explicit_closed_and_single_valued() {
        assert_eq!(
            command(BASE.as_bytes(), GitHashAlgorithm::Sha1)
                .unwrap()
                .index_source,
            IndexSource::Exact
        );
        assert_eq!(
            command(
                format!("{BASE}&index_source=current-native-v1").as_bytes(),
                GitHashAlgorithm::Sha1
            )
            .unwrap()
            .index_source,
            IndexSource::Current
        );
        for value in ["", "exact", "strict", "revalidated", "current-native-v2"] {
            assert_eq!(
                command(
                    format!("{BASE}&index_source={value}").as_bytes(),
                    GitHashAlgorithm::Sha1
                )
                .err()
                .unwrap()
                .code,
                "unsupported_index_source"
            );
        }
        assert_eq!(
            command(
                format!("{BASE}&index_source=current-native-v1&index_source=current-native-v1")
                    .as_bytes(),
                GitHashAlgorithm::Sha1
            )
            .err()
            .unwrap()
            .code,
            "duplicate_field"
        );
    }
    #[test]
    fn parser_keeps_symbol_case_and_scope() {
        let c=command((BASE.to_owned()+"&path_prefix_hex=737263&symbol_name_hex=5468696e67&symbol_match=prefix&symbol_policy=required").as_bytes(),
            GitHashAlgorithm::Sha1).unwrap();
        assert_eq!(c.query.content().terms(), &[b"thing".to_vec()]);
        assert_eq!(c.query.path().prefixes(), &[b"src".to_vec()]);
        let (s, p) = c.query.symbols().unwrap();
        assert_eq!(s.name(), b"Thing");
        assert_eq!(p, SymbolPolicy::Required);
    }
    #[test]
    fn parser_refuses_writes_and_detached_symbol_options() {
        for suffix in [
            "&force=true",
            "&after=1",
            "&symbol_policy=required",
            "&symbol_kind=function",
        ] {
            assert!(
                command(
                    (BASE.to_owned() + suffix).as_bytes(),
                    GitHashAlgorithm::Sha1
                )
                .is_err()
            );
        }
    }
}
