//! Separate operator policy profile, not an additional grant on a code agent.
//! Native admission owns authorization, retry identity and canonical publication.
mod dismissal;
mod write;

use std::collections::BTreeMap;

use fgit_forge::event::protection::{ApprovalSurvivalRule, ReviewProtection};
use fgit_types::{GitHashAlgorithm, PrincipalId, RepositoryId, RepositoryIncarnationId, TenantId};

use super::super::json::{self, Object, Value, object, text};
use super::super::protocol::{self, ReadTools, Tool, ToolError};
use super::{NodeTools, Options, head, hex, mutations, outcomes, require_fields};

const SHOW: &str = "frankengit_protection_show";
const USAGE: &str = "usage: fg-mcp --protection-admin <storage-root> <tenant-id> <repository-id>
  --trusted-local --expected-incarnation <id>
  [--allow-read] [--allow-write] [--allow-outcomes] [--principal <id>]
  [--object-format sha1|sha256] [--max-messages <1..100000>]

Read, replace or recover required-review protection with independent grants.
At least one grant is required. Writes and recovery require --principal; reads
are never implicitly granted. Set replaces the complete policy at the supplied
version and epoch, using the original client key unchanged across retries.
Existing canonical administrators authorize replacement, not the new list.
An explicit operator write grant may install the first policy; its administrator
set must include the launch principal. Empty branches disable requirements while
retaining administrators. The write grant also permits exact administrator review
dismissal; ordinary code, issue, PR and reviewer-vote tools are not exposed.
This is operator-authorized local access, not remote IAM. Never proxy this
process to untrusted clients. Policy text cannot expand its launch grant.
MCP framing, serial execution, native request budgets and explicit node shutdown
are identical to the existing fg-mcp profile. No separate listener or runtime.";

#[derive(Clone, Debug)]
struct Launch {
    options: Options,
    read: bool,
    write: bool,
}

fn parse(arguments: &[String]) -> Result<Launch, String> {
    if arguments.len() < 3
        || arguments.len() > 16
        || arguments[0].is_empty()
        || arguments.iter().any(|arg| arg.len() > 4096)
    {
        return Err(USAGE.into());
    }
    let mut flags = BTreeMap::new();
    let mut cursor = 3;
    while cursor < arguments.len() {
        let flag = arguments[cursor].as_str();
        cursor += 1;
        let value = match flag {
            "--trusted-local" | "--allow-read" | "--allow-write" | "--allow-outcomes" => "",
            "--expected-incarnation" | "--object-format" | "--max-messages" | "--principal" => {
                let value = arguments
                    .get(cursor)
                    .ok_or("missing protection option value")?;
                cursor += 1;
                value.as_str()
            }
            _ => return Err("unknown protection option".into()),
        };
        if flags.insert(flag, value).is_some() {
            return Err("duplicate protection option".into());
        }
    }
    if !flags.contains_key("--trusted-local") {
        return Err("policy administration requires --trusted-local".into());
    }
    let read = flags.contains_key("--allow-read");
    let write = flags.contains_key("--allow-write");
    let recover = flags.contains_key("--allow-outcomes");
    if !read && !write && !recover {
        return Err("at least one explicit policy grant is required".into());
    }
    let principal = flags
        .get("--principal")
        .map(|value| canonical_principal(value).map_err(|_| "invalid principal ID".to_owned()))
        .transpose()?;
    if (write || recover) != principal.is_some() {
        return Err("--principal is required exactly when writes or outcomes are granted".into());
    }
    let incarnation = flags
        .get("--expected-incarnation")
        .ok_or("--expected-incarnation is required")?;
    let incarnation =
        RepositoryIncarnationId::from_hex(incarnation).map_err(|_| "invalid incarnation ID")?;
    let format = match flags.get("--object-format").copied().unwrap_or("sha1") {
        "sha1" => GitHashAlgorithm::Sha1,
        "sha256" => GitHashAlgorithm::Sha256,
        _ => return Err("unsupported object format".into()),
    };
    let maximum = flags
        .get("--max-messages")
        .map(|value| json::decimal(value))
        .transpose()?
        .unwrap_or(1024);
    if !(1..=100_000).contains(&maximum) {
        return Err("message bound must be 1..100000".into());
    }
    Ok(Launch {
        options: Options {
            storage: arguments[0].clone().into(),
            tenant: TenantId::from_hex(&arguments[1]).map_err(|_| "invalid tenant ID")?,
            repository: RepositoryId::from_hex(&arguments[2])
                .map_err(|_| "invalid repository ID")?,
            format,
            incarnation: Some(incarnation),
            queues: Default::default(),
            agent_context: false,
            artifacts: false,
            artifact_root: None,
            agent_token_file: None,
            max_messages: maximum as usize,
            index_maintenance: None,
            issues: false,
            discussions: false,
            pulls: false,
            source: false,
            writes: Default::default(),
            outcomes: recover,
            principal,
        },
        read,
        write,
    })
}

fn canonical_principal(value: &str) -> Result<PrincipalId, ToolError> {
    if value.len() != 32
        || !value
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
    {
        return Err(ToolError::invalid("invalid_principal_id"));
    }
    PrincipalId::from_hex(value).map_err(|_| ToolError::invalid("invalid_principal_id"))
}

// No Deref, generic dispatch, or exposed NodeTools handle: the separate profile
// never inherits the ordinary backend's tool catalogue or capability ceilings.
struct ProtectionTools {
    backend: NodeTools,
    read: bool,
    write: bool,
}
impl ProtectionTools {
    fn open(launch: Launch) -> Result<Self, String> {
        let allow_stopped_intake = launch.write || launch.options.outcomes;
        Ok(Self {
            backend: NodeTools::open_authorized(launch.options, allow_stopped_intake)?,
            read: launch.read,
            write: launch.write,
        })
    }
    fn close(self) -> Result<(), String> {
        self.backend.close()
    }
    fn show(&self, args: &Object) -> Result<Value, ToolError> {
        require_fields(args, &["expected_head"])?;
        let expected = head(args, 0)?;
        let node = &self.backend.node;
        let request = fgit_cli::command_request_context(&node);
        let selected = node
            .runtime()
            .block_on(node.read_review_protection_in(&request))
            .map_err(|_| ToolError::failed("protection_read_failed"))?;
        if expected.is_some_and(|expected| expected != selected.source_head) {
            return Err(ToolError::failed("snapshot_moved"));
        }
        let policy = selected.protection();
        if selected.event.is_some() != policy.is_some() {
            return Err(ToolError::failed("invalid_protection_state"));
        }
        let mut result = self.backend.header(selected.source_head);
        result.insert("schema_version".into(), json::number(1));
        result.insert("type".into(), text("repository_review_protection"));
        result.insert("source_head".into(), text(selected.source_head.to_string()));
        result.insert(
            "policy_epoch".into(),
            text(selected.policy_epoch.get().to_string()),
        );
        result.insert(
            "version".into(),
            text(selected.version().map_or(0, |v| v.get()).to_string()),
        );
        result.insert("installed".into(), Value::Bool(policy.is_some()));
        result.insert(
            "enabled".into(),
            Value::Bool(policy.is_some_and(|p| !p.branches.is_empty() || p.ref_policy.is_some())),
        );
        result.insert(
            "policy".into(),
            policy.map(policy_value).transpose()?.unwrap_or(Value::Null),
        );
        result.insert("complete".into(), Value::Bool(true));
        result.insert("transaction_created".into(), Value::Bool(false));
        result.insert("published".into(), Value::Bool(false));
        Ok(Value::Object(result))
    }
}

fn policy_value(policy: &ReviewProtection) -> Result<Value, ToolError> {
    policy
        .validate()
        .map_err(|_| ToolError::failed("invalid_protection_state"))?;
    let ref_policy = match &policy.ref_policy {
        Some(snapshot) => object([
            ("snapshot_id", text(snapshot.id().to_string())),
            (
                "profile",
                text(
                    fgit_forge::event::protection::ref_policy_profile_name(snapshot)
                        .map_err(|_| ToolError::failed("invalid_policy_profile"))?,
                ),
            ),
            ("mode", text("enforce")),
            (
                "frame_hex",
                text(hex(&snapshot
                    .encode()
                    .map_err(|_| ToolError::failed("invalid_policy_frame"))?)),
            ),
        ]),
        None => Value::Null,
    };
    Ok(object([
        ("ref_policy", ref_policy),
        (
            "administrators",
            Value::Array(
                policy
                    .administrators
                    .iter()
                    .map(|id| text(id.to_string()))
                    .collect(),
            ),
        ),
        (
            "branches",
            Value::Array(
                policy
                    .branches
                    .iter()
                    .map(|branch| {
                        let mut entry = Object::from([
                            ("reference_hex".into(), text(hex(branch.name.as_bytes()))),
                            (
                                "reference_utf8".into(),
                                std::str::from_utf8(branch.name.as_bytes())
                                    .map_or(Value::Null, text),
                            ),
                            (
                                "required_reviewers".into(),
                                Value::Array(
                                    branch
                                        .reviewers
                                        .iter()
                                        .map(|id| text(id.to_string()))
                                        .collect(),
                                ),
                            ),
                            (
                                "required_approvals".into(),
                                json::number(u64::from(branch.required_approvals)),
                            ),
                            (
                                "require_merge_queue".into(),
                                Value::Bool(branch.require_merge_queue),
                            ),
                            (
                                "path_reviews".into(),
                                Value::Array(branch.path_reviews.iter().map(|rule| object([
                                    ("path_hex", text(hex(&rule.path))),
                                    ("scope", text(match rule.scope {
                                        fgit_forge::event::protection::PathReviewScope::Exact => "exact",
                                        fgit_forge::event::protection::PathReviewScope::Subtree => "subtree",
                                    })),
                                    ("required_reviewers", Value::Array(rule.reviewers.iter().map(|id| text(id.to_string())).collect())),
                                    ("required_approvals", json::number(u64::from(rule.required_approvals))),
                                ])).collect()),
                            ),
                            (
                                "required_checks".into(),
                                Value::Array(
                                    branch
                                        .required_checks
                                        .iter()
                                        .map(|check| {
                                            object([
                                                (
                                                    "source_ref_hex",
                                                    text(hex(check.source_ref.as_bytes())),
                                                ),
                                                ("publisher", text(check.publisher.to_string())),
                                                ("graph_root", text(hex(&check.graph_root))),
                                                ("job", text(&check.job)),
                                            ])
                                        })
                                        .collect(),
                                ),
                            ),
                            (
                                "required_candidate_checks".into(),
                                Value::Array(
                                    branch
                                        .required_candidate_checks
                                        .iter()
                                        .map(|check| {
                                            object([
                                                ("publisher", text(check.publisher.to_string())),
                                                ("graph_root", text(hex(&check.graph_root))),
                                                ("job", text(&check.job)),
                                            ])
                                        })
                                        .collect(),
                                ),
                            ),
                        ]);
                        if !branch.allowed_merge_methods.is_all() {
                            entry.insert(
                                "allowed_merge_methods".into(),
                                Value::Array(
                                    branch
                                        .allowed_merge_methods
                                        .tokens()
                                        .into_iter()
                                        .map(text)
                                        .collect(),
                                ),
                            );
                        }
                        if branch.approval_survival != ApprovalSurvivalRule::ExactCandidate {
                            entry.insert(
                                "approval_survival".into(),
                                text(branch.approval_survival.token()),
                            );
                        }
                        if branch.require_authenticated_reviewers {
                            entry.insert(
                                "require_authenticated_reviewers".into(),
                                Value::Bool(true),
                            );
                        }
                        Value::Object(entry)
                    })
                    .collect(),
            ),
        ),
    ]))
}

/// Every tool this profile can serve, for the registry parity check.
pub(super) fn registered_tools() -> [Tool; 3] {
    [tool(), write::tool(), dismissal::tool()]
}

pub(super) fn tool() -> Tool {
    let mut properties = Object::new();
    properties.insert(
        "expected_head".into(),
        object([
            ("type", text("string")),
            ("maxLength", json::number(140)),
            (
                "description",
                text("Optional exact snapshot_token. A moved head refuses, never silently repins."),
            ),
        ]),
    );
    Tool {
        name: SHOW,
        description: "Read complete required-review protection, optional reference DSL snapshot and canonical frame, administrators, version and policy epoch at one authenticated head. Absent policy differs from an installed policy with no protected branches. Read-only; does not grant administration or code access.",
        schema: mutations::input_schema(properties, &[]),
    }
}

impl ReadTools for ProtectionTools {
    fn tools(&self) -> Vec<Tool> {
        let mut tools = Vec::new();
        if self.read {
            tools.push(tool());
        }
        if self.write {
            tools.push(write::tool());
            tools.push(dismissal::tool());
        }
        if self.backend.options.outcomes {
            tools.extend(outcomes::tools());
        }
        tools
    }
    fn is_mutation(&self, name: &str) -> bool {
        self.write && matches!(name, write::NAME | dismissal::NAME)
    }
    fn result_is_error(&self, name: &str, value: &Value) -> bool {
        self.is_mutation(name)
            && value
                .object()
                .and_then(|fields| fields.get("outcome"))
                .and_then(Value::text)
                == Some("refused")
    }
    fn call(&mut self, name: &str, args: &Object) -> Result<Value, ToolError> {
        if self.read && name == SHOW {
            return self.show(args);
        }
        if self.write && name == write::NAME {
            return write::call(&self.backend, args);
        }
        if self.write && name == dismissal::NAME {
            return dismissal::call(self, args);
        }
        if self.backend.options.outcomes && name == outcomes::NAME {
            return outcomes::call(&self.backend, args);
        }
        Err(ToolError::invalid("tool_not_granted"))
    }
}

pub(in crate::mcp) fn run(arguments: &[String]) -> Result<(), String> {
    if arguments == ["--help"] {
        eprintln!("{USAGE}");
        return Ok(());
    }
    let launch = parse(arguments)?;
    let maximum = launch.options.max_messages;
    let mut tools = ProtectionTools::open(launch)?;
    let served = protocol::serve(
        &mut std::io::stdin().lock(),
        &mut std::io::stdout().lock(),
        &mut tools,
        maximum,
    );
    let closed = tools.close();
    match (served, closed) {
        (Ok(()), Ok(())) => Ok(()),
        (Err(error), Ok(())) | (Ok(()), Err(error)) => Err(error),
        (Err(error), Err(cleanup)) => Err(format!("{error}; {cleanup}")),
    }
}

#[cfg(test)]
mod integration_tests;
#[cfg(test)]
mod tests;
#[cfg(test)]
mod write_tests;
