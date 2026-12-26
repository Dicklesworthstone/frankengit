//! Real node operations, not fixtures or a CLI subprocess. Grants and principal
//! are fixed at launch; repository text never selects an admission identity.
mod agent;
mod agent_context;
mod agent_orchestrator;
mod artifacts;
mod candidate;
mod check_evidence;
mod checks;
mod default_branch;
mod discussions;
mod events;
mod graph_views;
mod history;
mod issue_writes;
mod issues;
mod merge_writes;
mod milestones;
mod mutations;
mod notifications;
mod outcomes;
pub(super) mod protection;
mod pull_comments;
mod pull_labels;
mod pull_reviews;
mod pull_writes;
mod pulls;
mod queues;
mod ref_history;
mod refs;
mod related;
mod retrieval;
mod review;
mod review_writes;
mod search;
mod source;
mod source_writes;
mod tags;
mod verified_blob;
mod verified_object;
mod verified_ref;
use super::Options;
use super::json::{self, Object, Value, object, text};
use super::protocol::{ReadTools, Tool, ToolError, fields};
use fgit_node::index_maintenance::maintenance_notice;
use fgit_node::{IssueReadRefusal, NodeConfig, OneNode};
use fgit_types::{
    CANONICAL_CODEC_VERSION, DigestAlgorithmId, DigestBytes, RepositoryAuthorityHeadId,
};

pub(super) struct NodeTools {
    // Field order is the unwind backstop: stop/join children before dropping
    // the parent runtime. Normal shutdown consumes their terminal results.
    maintenance: Option<fgit_node::SourceIndexService>,
    node: OneNode,
    options: Options,
    agent: Option<agent::Profile>,
}
impl NodeTools {
    pub(super) fn open(options: Options) -> Result<Self, String> {
        options.validate_access()?;
        let allow_stopped_intake =
            options.writes.any() || options.queues.mutation() || options.reads.outcomes();
        Self::open_authorized(options, allow_stopped_intake)
    }
    // Each profile validates its own launch grants before sharing this node
    // lifecycle. This helper never registers tools or creates capabilities.
    fn open_authorized(options: Options, allow_stopped_intake: bool) -> Result<Self, String> {
        fgit_schema::mcp::validate_server_parity(
            &all_registered_tool_names(),
            fgit_schema::mcp::REGISTRY,
        )
        .map_err(|error| error.to_string())?;
        // Read the bounded private secret before acquiring repository/runtime
        // resources. The file is selected at launch, never by tool arguments.
        let agent = agent::Profile::load(&options)?;
        let mut config =
            NodeConfig::new(options.storage.clone(), options.tenant, options.repository)
                .with_object_format(options.format)
                .with_worker_threads(2);
        if let Some(root) = &options.artifact_root {
            config = config.with_workflow_artifact_root(root.clone());
        }
        fgit_object_fabric::local::validate_storage_features_read_only(&options.storage)
            .map_err(|error| format!("MCP repository could not be opened: {error}"))?;
        let mut node =
            OneNode::open_existing(config).map_err(|_| "MCP repository could not be opened")?;
        let startup = (|| -> Result<(), String> {
            if options
                .incarnation
                .is_some_and(|id| id != node.repository_incarnation_id())
            {
                return Err("MCP repository incarnation does not match launch binding".into());
            }
            // Authenticate even when new-publication intake is stopped. A
            // missing/corrupt authority cannot become a usable recovery server.
            let head = node
                .runtime()
                .block_on(node.authenticate_authority_head())
                .map_err(|_| "MCP repository authority could not be authenticated")?;
            #[cfg(unix)]
            if options.reads.artifacts() {
                node.validate_workflow_artifact_storage().map_err(|error| {
                    format!("MCP workflow artifact storage refused: {}", error.code())
                })?;
            }
            if node
                .bring_into_service(head.receipt().generation())
                .is_err()
            {
                if !allow_stopped_intake {
                    return Err("MCP repository read service unavailable".into());
                }
                // Historical lookup and identical terminal retries precede
                // intake inside OneNode. New mutations still hit its own gate.
                eprintln!(
                    "MCP service intake unavailable; historical recovery may remain available"
                );
            }
            Ok(())
        })();
        if let Err(error) = startup {
            return match node.shutdown() {
                Ok(()) => Err(error),
                Err(_) => Err(format!("{error}; MCP node shutdown also failed")),
            };
        }
        let maintenance = match options.index_maintenance.clone() {
            Some(group) => match fgit_node::SourceIndexService::start(&node, group, None) {
                Ok(Some(service)) => Some(service),
                result => {
                    let detail = match result {
                        Err(error) => error.to_string(),
                        _ => "maintenance stopped during startup".into(),
                    };
                    let error = format!("MCP index maintenance startup failed: {detail}");
                    return match node.shutdown() {
                        Ok(()) => Err(error),
                        Err(_) => Err(format!("{error}; MCP node shutdown also failed")),
                    };
                }
            },
            None => None,
        };
        Ok(Self {
            maintenance,
            node,
            options,
            agent,
        })
    }
    pub(super) fn close(mut self) -> Result<(), String> {
        // An EOF or failed response does not abandon an original candidate.
        // Signal/drain/join all children before closing the parent database/runtime.
        let maintenance = self
            .maintenance
            .take()
            .map(|service| service.finish())
            .transpose()
            .map_err(|error| format!("MCP index maintenance drain failed: {error}"));
        let shutdown = self.node.shutdown().map_err(|_| {
            "MCP node shutdown failed; do not infer rollback of submitted mutations".to_owned()
        });
        match (maintenance, shutdown) {
            (Ok(_), Ok(())) => Ok(()),
            (Err(error), Ok(())) | (Ok(_), Err(error)) => Err(error),
            (Err(error), Err(cleanup)) => Err(format!("{error}; {cleanup}")),
        }
    }
    /// Tools that need no index keep working while an index cannot be maintained.
    /// A refusal for a stale or missing index says when that is the reason.
    fn explain_index(&self, mut error: ToolError) -> ToolError {
        if error.detail.is_none()
            && let Some(service) = &self.maintenance
        {
            error.detail = maintenance_notice(&service.status(), error.code).map(str::to_owned);
        }
        error
    }
    fn header(&self, head: RepositoryAuthorityHeadId) -> Object {
        let Value::Object(fields) = object([
            ("tenant_id", text(self.options.tenant.to_string())),
            ("repository_id", text(self.options.repository.to_string())),
            (
                "repository_incarnation",
                text(self.node.repository_incarnation_id().to_string()),
            ),
            ("object_format", text(self.options.format.as_str())),
            ("snapshot_token", text(head_token(head))),
            ("read_only", Value::Bool(true)),
        ]) else {
            unreachable!()
        };
        fields
    }

    fn command_context(&self) -> fgit_node::NodeRequestContext {
        if let Some(request) = self
            .agent
            .as_ref()
            .and_then(|profile| profile.request.as_ref())
        {
            return request.context(&self.node);
        }
        let context = fgit_cli::command_request_context(&self.node);
        if self.options.agent_token_file.is_some() {
            // An adapter reached outside its authenticated call cannot
            // acquire the trusted-local command budget as a fallback.
            context.cancel();
        }
        context
    }

    fn source_read_context(
        &self,
    ) -> Result<fgit_node::source_retrieval::authorization::SourceReadContext, ToolError> {
        if self.options.agent_token_file.is_some() {
            return agent::source_read_context(self);
        }
        Ok(
            fgit_node::source_retrieval::authorization::SourceReadContext::trusted_local_mcp(
                &self.node,
            ),
        )
    }
}

pub(super) fn tools_for_options(options: &Options) -> Vec<Tool> {
    let mut tools = Vec::new();
    if notifications::read_permitted(options) {
        tools.extend(notifications::read_tools());
    }
    if notifications::write_permitted(options) {
        tools.extend(notifications::write_tools());
    }
    tools.extend(queues::tools(options.queues, options.writes.pulls()));
    if options.reads.agent_context() {
        tools.push(agent_context::tool());
        if options.agent_token_file.is_none() {
            if options.reads.source() {
                tools.push(agent_orchestrator::situation_tool());
            }
            if options.writes.source() {
                tools.push(agent_orchestrator::execute_tool());
            }
            if options.reads.outcomes() {
                tools.push(agent_orchestrator::recover_tool());
            }
        }
    }
    if options.reads.artifacts() {
        tools.extend(artifacts::tools());
    }
    if options.reads.issues() {
        tools.extend(issues::tools());
        tools.extend(milestones::read_tools());
    }
    if options.reads.discussions() {
        tools.extend(discussions::read_tools());
    }
    if options.reads.pulls() {
        tools.extend(pulls::tools());
        tools.push(checks::tool());
        if options.reads.artifacts() || options.agent_token_file.is_some() {
            tools.push(check_evidence::tool());
        }
        tools.push(pull_comments::read_tool());
        tools.push(pull_labels::read_tool());
        tools.push(pull_reviews::tool());
    }
    if options.reads.source() {
        tools.extend(source::tools());
        tools.push(verified_blob::tool());
        tools.push(verified_object::tool());
        tools.push(verified_ref::tool());
        tools.extend(search::tools());
        tools.push(if options.agent_token_file.is_some() {
            candidate::agent_tool()
        } else {
            candidate::tool()
        });
        tools.push(refs::tool());
        if options.agent_token_file.is_none() {
            tools.push(ref_history::tool());
        }
        tools.push(default_branch::read_tool());
        tools.push(graph_views::read_tool());
        tools.extend(retrieval::tools());
        tools.push(tags::read_tool());
    }
    if options.writes.issues() {
        tools.extend(issue_writes::tools());
        tools.extend(milestones::write_tools());
    }
    if options.writes.discussions() {
        tools.extend(discussions::write_tools());
    }
    if options.writes.pulls() {
        tools.extend(pull_writes::tools());
        tools.push(pull_comments::write_tool());
        tools.push(pull_comments::append_tool());
        tools.push(pull_labels::write_tool());
        tools.push(pull_labels::add_tool());
    }
    if options.writes.source() {
        if options.agent_token_file.is_some() {
            tools.push(source_writes::agent_tool());
            tools.push(source_writes::agent_branch_tool());
        } else {
            tools.extend(source_writes::tools());
            tools.extend(tags::write_tools());
        }
    }
    if options.writes.default_branch() && options.agent_token_file.is_none() {
        tools.push(default_branch::write_tool());
    }
    if options.writes.reviews() {
        tools.extend(review_writes::tools());
    }
    if options.writes.merges() {
        tools.extend(merge_writes::tools());
    }
    if options.reads.outcomes() {
        tools.extend(outcomes::tools());
    }
    if options.reads.issues() || options.reads.pulls() || options.reads.discussions() {
        tools.push(events::tool());
    }
    tools.extend(review::tools(options.reads.source(), options.reads.pulls()));
    if options.reads.source() {
        tools.extend(history::tools());
        tools.push(related::tool());
    }
    if options.agent_token_file.is_some() {
        tools.retain(|tool| agent::operation(options, tool.name).is_some());
    }
    tools
}

pub(super) fn all_registered_tool_names() -> Vec<&'static str> {
    let full_options = Options {
        storage: std::path::PathBuf::new(),
        tenant: fgit_types::TenantId::from_bytes([0x11; 16]),
        repository: fgit_types::RepositoryId::from_bytes([0x22; 16]),
        format: fgit_types::GitHashAlgorithm::Sha1,
        incarnation: Some(fgit_types::RepositoryIncarnationId::from_bytes([0x33; 16])),
        queues: super::QueueGrants {
            read: true,
            write: true,
            land: true,
        },
        artifact_root: None,
        agent_token_file: None,
        writes: super::WriteGrants::default()
            .with_issues(true)
            .with_discussions(true)
            .with_notifications(true)
            .with_pulls(true)
            .with_source(true)
            .with_default_branch(true)
            .with_reviews(true)
            .with_merges(true),
        principal: Some(fgit_types::PrincipalId::from_bytes([0x44; 16])),
        max_messages: 1,
        index_maintenance: None,
        reads: crate::mcp::ReadGrants::default()
            .with_issues(true)
            .with_discussions(true)
            .with_pulls(true)
            .with_source(true)
            .with_agent_context(true)
            .with_artifacts(true)
            .with_outcomes(true),
    };
    let mut names: Vec<&'static str> = tools_for_options(&full_options)
        .into_iter()
        .map(|tool| tool.name)
        .collect();
    names.extend(protection::registered_tools().map(|tool| tool.name));
    names
}

impl ReadTools for NodeTools {
    fn service_ready(&mut self) -> Result<(), &'static str> {
        if let Some(service) = &mut self.maintenance {
            service
                .activate()
                .map_err(|_| "index_maintenance_activation_failed")?;
        }
        Ok(())
    }
    fn begin_message(&mut self) {
        if let Some(profile) = &mut self.agent {
            profile.response = None;
        }
    }
    fn response_checkpoint(&self, output_bytes: u64) -> Result<(), &'static str> {
        if let Some(profile) = &self.agent {
            agent::response_checkpoint(profile, output_bytes)?;
        }
        Ok(())
    }
    fn finish_response(&mut self) {
        self.begin_message();
    }
    fn tools(&self) -> Vec<Tool> {
        tools_for_options(&self.options)
    }
    fn is_mutation(&self, name: &str) -> bool {
        if self.options.agent_token_file.is_some() {
            return agent::operation(&self.options, name).is_some_and(agent::is_write);
        }
        (notifications::write_permitted(&self.options) && notifications::is_write(name))
            || (self.options.writes.issues() && issue_writes::is_tool(name))
            || (self.options.writes.issues() && milestones::is_write(name))
            || (self.options.writes.discussions() && discussions::is_write(name))
            || (self.options.writes.pulls() && pull_writes::is_tool(name))
            || (self.options.writes.pulls()
                && matches!(
                    name,
                    pull_comments::WRITE
                        | pull_comments::APPEND
                        | pull_labels::WRITE
                        | pull_labels::ADD
                ))
            || (self.options.reads.agent_context()
                && self.options.writes.source()
                && self.options.agent_token_file.is_none()
                && name == agent_orchestrator::EXECUTE_ECC)
            || (self.options.writes.source() && source_writes::is_tool(name))
            || (self.options.writes.source() && tags::is_write(name))
            || (self.options.writes.default_branch() && name == default_branch::WRITE)
            || (self.options.writes.reviews() && name == review_writes::NAME)
            || (self.options.writes.merges() && merge_writes::is_tool(name))
            || queues::is_mutation(self.options.queues, self.options.writes.pulls(), name)
    }
    fn result_is_error(&self, name: &str, value: &Value) -> bool {
        retrieval::result_is_error(name, value)
            || (self.is_mutation(name)
                && value
                    .object()
                    .and_then(|v| v.get("outcome"))
                    .and_then(Value::text)
                    == Some("refused"))
    }
    fn call(&mut self, name: &str, args: &Object) -> Result<Value, ToolError> {
        let result = if self.options.agent_token_file.is_some() {
            agent::call(self, name, args)
        } else {
            self.call_granted(name, args)
        };
        result.map_err(|error| self.explain_index(error))
    }
}

impl NodeTools {
    /// Dispatch only after the selected launch profile has checked its boundary.
    fn call_granted(&self, name: &str, args: &Object) -> Result<Value, ToolError> {
        if notifications::read_permitted(&self.options) && notifications::is_read(name) {
            return notifications::read(self, name, args);
        }
        if notifications::write_permitted(&self.options) && notifications::is_write(name) {
            return notifications::write(self, name, args);
        }
        if queues::permitted(self.options.queues, self.options.writes.pulls(), name) {
            return queues::call(self, name, args);
        }
        if name == events::NAME
            && (self.options.reads.issues()
                || self.options.reads.pulls()
                || self.options.reads.discussions())
        {
            return events::call(self, args);
        }
        if self.options.writes.issues() && issue_writes::is_tool(name) {
            return issue_writes::call(self, name, args);
        }
        if self.options.writes.issues() && milestones::is_write(name) {
            return milestones::write(self, name, args);
        }
        if self.options.writes.discussions() && discussions::is_write(name) {
            return discussions::write(self, name, args);
        }
        if self.options.writes.pulls() && pull_writes::is_tool(name) {
            return pull_writes::call(self, name, args);
        }
        if self.options.writes.pulls() && name == pull_comments::WRITE {
            return pull_comments::append(self, args);
        }
        if self.options.writes.pulls() && name == pull_comments::APPEND {
            return pull_comments::append_comment(self, args);
        }
        if self.options.writes.pulls() && name == pull_labels::WRITE {
            return pull_labels::write(self, args);
        }
        if self.options.writes.pulls() && name == pull_labels::ADD {
            return pull_labels::add(self, args);
        }
        if self.options.writes.source() && source_writes::is_tool(name) {
            return source_writes::call(self, name, args);
        }
        if self.options.writes.source() && tags::is_write(name) {
            return tags::write(self, name, args);
        }
        if self.options.writes.default_branch() && name == default_branch::WRITE {
            return default_branch::write(self, args);
        }
        if self.options.writes.reviews() && name == review_writes::NAME {
            return review_writes::call(self, args);
        }
        if self.options.writes.merges() && merge_writes::is_tool(name) {
            return merge_writes::call(self, name, args);
        }
        if self.options.reads.outcomes() && name == outcomes::NAME {
            return outcomes::call(self, args);
        }
        if self.options.reads.agent_context() && name == agent_context::NAME {
            return agent_context::call(self, args);
        }
        if self.options.reads.agent_context()
            && self.options.reads.source()
            && self.options.agent_token_file.is_none()
            && name == agent_orchestrator::SITUATION
        {
            return agent_orchestrator::call_situation(self, args);
        }
        if self.options.reads.agent_context()
            && self.options.writes.source()
            && self.options.agent_token_file.is_none()
            && name == agent_orchestrator::EXECUTE_ECC
        {
            return agent_orchestrator::call_execute(self, args);
        }
        if self.options.reads.agent_context()
            && self.options.reads.outcomes()
            && self.options.agent_token_file.is_none()
            && name == agent_orchestrator::RECOVER_ECC
        {
            return agent_orchestrator::call_recover(self, args);
        }
        if self.options.reads.artifacts() && artifacts::is_tool(name) {
            return artifacts::call(self, name, args);
        }
        if self.options.reads.issues()
            && matches!(
                name,
                "frankengit_issue_list" | "frankengit_issue_show" | "frankengit_issue_search"
            )
        {
            return issues::call(self, name, args);
        }
        if self.options.reads.issues() && milestones::is_read(name) {
            return milestones::read(self, name, args);
        }
        if self.options.reads.discussions() && discussions::is_read(name) {
            return discussions::read(self, name, args);
        }
        if self.options.reads.pulls()
            && matches!(
                name,
                "frankengit_pull_list" | "frankengit_pull_show" | "frankengit_pull_search"
            )
        {
            return pulls::call(self, name, args);
        }
        if self.options.reads.pulls()
            && (self.options.reads.artifacts() || self.options.agent_token_file.is_some())
            && name == check_evidence::NAME
        {
            return check_evidence::call(self, args);
        }
        if self.options.reads.pulls() && name == checks::NAME {
            return checks::call(self, args);
        }
        if self.options.reads.pulls() && name == pull_comments::READ {
            return pull_comments::read(self, args);
        }
        if self.options.reads.pulls() && name == pull_labels::READ {
            return pull_labels::read(self, args);
        }
        if self.options.reads.pulls() && name == pull_reviews::NAME {
            return pull_reviews::call(self, args);
        }
        if self.options.reads.source()
            && matches!(
                name,
                "frankengit_source_tree"
                    | "frankengit_source_blob"
                    | source::HISTORICAL_TREE
                    | source::HISTORICAL_BLOB
            )
        {
            return source::call(self, name, args);
        }
        if self.options.reads.source() && name == verified_blob::NAME {
            return verified_blob::call(self, args);
        }
        if self.options.reads.source() && name == verified_object::NAME {
            return verified_object::call(self, args);
        }
        if self.options.reads.source() && name == verified_ref::NAME {
            return verified_ref::call(self, args);
        }
        if self.options.reads.source() && name == candidate::NAME {
            return candidate::call(self, args);
        }
        if self.options.reads.source() && name == default_branch::READ {
            return default_branch::read(self, args);
        }
        if self.options.reads.source() && name == graph_views::READ {
            return graph_views::read(self, args);
        }
        if self.options.reads.source() && name == refs::NAME {
            return refs::call(self, args);
        }
        if self.options.reads.source() && name == ref_history::NAME {
            return ref_history::call(self, args);
        }
        if self.options.reads.source() && name == tags::INSPECT {
            return tags::inspect(self, args);
        }
        if self.options.reads.source() && matches!(name, retrieval::INITIAL | retrieval::CONTEXT) {
            return retrieval::call(self, name, args);
        }
        if self.options.reads.source() && name == search::INDEXED_NAME {
            return search::call_indexed(self, args);
        }
        if self.options.reads.source() && name == search::NAME {
            return search::call(self, args);
        }
        if self.options.reads.source() && name == search::BATCH_NAME {
            return search::call_batch(self, args);
        }
        if self.options.reads.source() && name == search::SYMBOLS_NAME {
            return search::call_symbols(self, args);
        }
        if review::permitted(
            self.options.reads.source(),
            self.options.reads.pulls(),
            name,
        ) {
            return review::call(self, name, args);
        }
        if self.options.reads.source() && matches!(name, history::LOG | history::BLAME) {
            return history::call(self, name, args);
        }
        if self.options.reads.source() && name == related::NAME {
            return related::call(self, args);
        }
        Err(ToolError::invalid("tool_not_granted"))
    }
}
fn require_fields(args: &Object, allowed: &[&str]) -> Result<(), ToolError> {
    if !fields(args, allowed) {
        return Err(ToolError::invalid("unknown_argument"));
    }
    Ok(())
}
fn string<'a>(args: &'a Object, name: &str) -> Result<Option<&'a str>, ToolError> {
    args.get(name)
        .map(|value| value.text().ok_or(ToolError::invalid("expected_string")))
        .transpose()
}
fn decimal(args: &Object, name: &str, default: u64) -> Result<u64, ToolError> {
    string(args, name)?
        .map(json::decimal)
        .transpose()
        .map(|n| n.unwrap_or(default))
        .map_err(|_| ToolError::invalid("invalid_decimal_string"))
}
fn limit(args: &Object) -> Result<u16, ToolError> {
    let n = args
        .get("limit")
        .map(|v| v.unsigned().ok_or(ToolError::invalid("invalid_limit")))
        .transpose()?
        .unwrap_or(5);
    if !(1..=20).contains(&n) {
        return Err(ToolError::invalid("invalid_limit"));
    }
    Ok(n as u16)
}
fn head(args: &Object, after: u64) -> Result<Option<RepositoryAuthorityHeadId>, ToolError> {
    let value = string(args, "expected_head")?.map(parse_head).transpose()?;
    if after != 0 && value.is_none() {
        return Err(ToolError::invalid("snapshot_required"));
    }
    Ok(value)
}
fn head_token(head: RepositoryAuthorityHeadId) -> String {
    let id = head.as_internal_object_id();
    format!(
        "alg:{}:{}",
        id.algorithm().code_point(),
        hex(id.digest().as_bytes())
    )
}
fn hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        out.push(char::from(HEX[usize::from(byte >> 4)]));
        out.push(char::from(HEX[usize::from(byte & 15)]));
    }
    out
}
fn unhex(value: &str, maximum: usize) -> Result<Vec<u8>, ToolError> {
    if value.len() > maximum * 2
        || !value.len().is_multiple_of(2)
        || !value
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        return Err(ToolError::invalid("invalid_hex_bytes"));
    }
    let digit = |b: u8| if b <= b'9' { b - b'0' } else { b - b'a' + 10 };
    Ok(value
        .as_bytes()
        .as_chunks::<2>()
        .0
        .iter()
        .map(|p| digit(p[0]) * 16 + digit(p[1]))
        .collect())
}
fn parse_head(value: &str) -> Result<RepositoryAuthorityHeadId, ToolError> {
    let bad = || ToolError::invalid("invalid_snapshot_token");
    let (algorithm, bytes) = value
        .strip_prefix("alg:")
        .and_then(|v| v.split_once(':'))
        .ok_or_else(bad)?;
    let algorithm = DigestAlgorithmId::try_new(
        u16::try_from(json::decimal(algorithm).map_err(|_| bad())?).map_err(|_| bad())?,
    )
    .map_err(|_| bad())?;
    let bytes = unhex(bytes, 64)?;
    if bytes.is_empty() {
        return Err(bad());
    }
    let digest = DigestBytes::try_new(&bytes).map_err(|_| bad())?;
    Ok(RepositoryAuthorityHeadId::from_digest(
        algorithm,
        CANONICAL_CODEC_VERSION,
        digest,
    ))
}
fn issue_error(error: IssueReadRefusal) -> ToolError {
    match error {
        IssueReadRefusal::SnapshotMoved => ToolError::failed("snapshot_unavailable"),
        IssueReadRefusal::SnapshotRequired => ToolError::invalid("snapshot_required"),
        IssueReadRefusal::InvalidLimit => ToolError::invalid("invalid_limit"),
        _ => ToolError::failed("repository_read_failed"),
    }
}
fn schema(show: bool) -> Value {
    let mut properties = BTreeMapForSchema::new();
    properties.insert(
        "limit".to_owned(),
        object([
            ("type", text("integer")),
            ("minimum", json::number(1)),
            ("maximum", json::number(20)),
            ("default", json::number(5)),
        ]),
    );
    properties.insert(
        if show { "after_version" } else { "after" }.to_owned(),
        decimal_schema(),
    );
    properties.insert(
        "expected_head".to_owned(),
        object([
            ("type", text("string")),
            ("maxLength", json::number(140)),
            (
                "description",
                text("Exact snapshot_token from the first page; mandatory with a nonzero cursor."),
            ),
        ]),
    );
    if show {
        properties.insert("number".to_owned(), decimal_schema());
    }
    object([
        ("type", text("object")),
        ("properties", Value::Object(properties)),
        (
            "required",
            Value::Array(if show {
                vec![text("number")]
            } else {
                Vec::new()
            }),
        ),
        ("additionalProperties", Value::Bool(false)),
    ])
}
type BTreeMapForSchema = std::collections::BTreeMap<String, Value>;
fn decimal_schema() -> Value {
    object([
        ("type", text("string")),
        ("pattern", text("^(0|[1-9][0-9]{0,19})$")),
        (
            "description",
            text("Exact unsigned decimal string; never a floating-point JSON number."),
        ),
    ])
}

#[cfg(test)]
mod tests {
    use super::*;
    use fgit_schema::mcp::{McpValidationError, REGISTRY, SupportProfile, validate_server_parity};
    use std::collections::BTreeSet;

    #[test]
    fn exact_integer_and_snapshot_arguments_cannot_be_lossily_coerced() {
        for bad in [
            json::number(1),
            text("01"),
            text("-1"),
            text("18446744073709551616"),
        ] {
            let Value::Object(args) = object([("after", bad)]) else {
                unreachable!()
            };
            assert!(decimal(&args, "after", 0).is_err());
        }
        let Value::Object(args) = object([("after", text(u64::MAX.to_string()))]) else {
            unreachable!()
        };
        assert_eq!(decimal(&args, "after", 0).unwrap(), u64::MAX);
        assert!(head(&args, 1).is_err());
        assert!(parse_head("alg:01:aa").is_err());
        assert!(parse_head("alg:1:GG").is_err());
        assert!(unhex("../secret", 4096).is_err());
    }

    #[test]
    fn server_tool_catalog_matches_fgit_schema_registry_and_refuses_planted_drift() {
        let server_names = all_registered_tool_names();
        assert_eq!(
            server_names.len(),
            REGISTRY
                .iter()
                .filter(|entry| entry.support_profile == SupportProfile::Active)
                .count()
        );
        assert!(server_names.contains(&default_branch::READ));
        assert!(server_names.contains(&default_branch::WRITE));
        assert!(server_names.contains(&graph_views::READ));
        assert!(server_names.contains(&pull_labels::READ));
        assert!(server_names.contains(&pull_labels::WRITE));
        assert!(server_names.contains(&pull_labels::ADD));
        assert!(server_names.contains(&"frankengit_pull_search"));
        assert!(server_names.contains(&pull_writes::REOPEN));
        assert!(server_names.contains(&pull_writes::RETARGET));
        assert!(server_names.contains(&source::HISTORICAL_TREE));
        assert!(server_names.contains(&source::HISTORICAL_BLOB));
        assert!(server_names.contains(&pull_comments::APPEND));
        assert!(server_names.contains(&source_writes::TRANSACTION));
        assert!(server_names.contains(&"frankengit_issue_append_comment"));
        assert!(server_names.contains(&"frankengit_discussion_append_comment"));
        for name in [
            "frankengit_issue_lock",
            "frankengit_issue_unlock",
            "frankengit_issue_set_milestone",
            "frankengit_issue_clear_milestone",
            "frankengit_issue_add_assignees",
            "frankengit_issue_add_labels",
        ] {
            assert!(server_names.contains(&name));
            let tool = issue_writes::tools()
                .into_iter()
                .find(|tool| tool.name == name)
                .unwrap();
            let contract = fgit_schema::mcp::find_tool(name).unwrap();
            let declared: BTreeSet<_> = contract
                .input_fields
                .iter()
                .map(|field| field.name)
                .collect();
            let schema = tool.schema.object().unwrap();
            let properties = schema["properties"].object().unwrap();
            let served: BTreeSet<_> = properties.keys().map(String::as_str).collect();
            assert_eq!(declared, served);
            assert_eq!(schema["additionalProperties"], Value::Bool(false));
        }
        let append = issue_writes::tools()
            .into_iter()
            .find(|tool| tool.name == "frankengit_issue_append_comment")
            .unwrap();
        let contract = fgit_schema::mcp::find_tool(append.name).unwrap();
        let properties = append.schema.object().unwrap()["properties"]
            .object()
            .unwrap();
        let declared: BTreeSet<_> = contract
            .input_fields
            .iter()
            .map(|field| field.name)
            .collect();
        let served: BTreeSet<_> = properties.keys().map(String::as_str).collect();
        assert_eq!(declared, served);
        assert!(!served.contains("expected_version"));
        // This is the exact parity gate open_authorized uses before opening a node.
        // Omitting append from the registry must reproduce the startup refusal.
        let missing_append: Vec<_> = REGISTRY
            .iter()
            .copied()
            .filter(|entry| entry.name != append.name)
            .collect();
        assert_eq!(
            validate_server_parity(&server_names, &missing_append),
            Err(McpValidationError::ServerToolMissingFromRegistry { tool: append.name }),
        );
        assert_eq!(validate_server_parity(&server_names, REGISTRY), Ok(()));

        // Also verify 1-for-1 set equality with committed mcp_parity_manifest.json active entries.
        let active_registry: BTreeSet<&'static str> = REGISTRY
            .iter()
            .filter(|entry| entry.support_profile == SupportProfile::Active)
            .map(|entry| entry.name)
            .collect();
        let server_set: BTreeSet<&'static str> = server_names.iter().copied().collect();
        assert_eq!(server_set, active_registry);

        // Planted drift 1: server tool missing from registry fails.
        let mut with_extra_server_tool = server_names.clone();
        with_extra_server_tool.push("frankengit_unregistered_server_tool");
        assert_eq!(
            validate_server_parity(&with_extra_server_tool, REGISTRY),
            Err(McpValidationError::ServerToolMissingFromRegistry {
                tool: "frankengit_unregistered_server_tool",
            })
        );

        // Planted drift 2: registry tool missing from server fails.
        let without_source_tree: Vec<&'static str> = server_names
            .iter()
            .copied()
            .filter(|&name| name != "frankengit_source_tree")
            .collect();
        assert_eq!(
            validate_server_parity(&without_source_tree, REGISTRY),
            Err(McpValidationError::RegistryToolMissingFromServer {
                tool: "frankengit_source_tree",
            })
        );
    }
}

#[cfg(test)]
mod candidate_workflow_tests;
#[cfg(test)]
mod integration_tests;
#[cfg(test)]
mod milestone_catalog_tests;
#[cfg(test)]
mod write_tests;
