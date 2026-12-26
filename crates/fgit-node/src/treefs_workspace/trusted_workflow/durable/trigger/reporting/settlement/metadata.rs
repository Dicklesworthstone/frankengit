//! Bounded original watch/dispatch/attempt bindings. Retained path strings are
//! compared with owner-derived paths; they are never followed as file authority.
use super::{
    Budget, GitOid, OneNode, OsStrExt, Path, PrivateDirectory, RefName, Run, Sources,
    TrustedWorkflowFailure, checkpoint, hex, invalid, read_private,
};
use crate::treefs_workspace::trusted_workflow::{
    SOURCE_LIMITS,
    durable::dispatch::{
        MAX_WORKFLOWS, WORKFLOW_DEFINITION_LIMIT, WORKFLOW_DEFINITION_SYMLINK, child_id,
        workflow_child,
    },
};
use fgit_crypto::sha256_digest;
use fgit_schema::json::{self, Object, Value};
use std::collections::BTreeSet;

pub(super) struct Definition {
    pub(super) run: [u8; 16],
    pub(super) path: Vec<u8>,
    pub(super) blob: GitOid,
    pub(super) graph: [u8; 32],
    pub(super) selected: bool,
}

pub(super) struct Dispatch {
    pub(super) directory: PrivateDirectory,
    pub(super) identity: [u8; 32],
    document: Value,
    pub(super) definitions: Vec<Definition>,
}

/// What an event record says about itself. The caller starts from a folder
/// name; the record has to name exactly this folder and this repository.
pub(in super::super::super) struct Subject {
    pub(in super::super::super) reference: RefName,
    pub(in super::super::super) workflow_directory: Vec<u8>,
    pub(in super::super::super) commit: GitOid,
}

/// `None` is a readable record of another repository that uses the same run
/// parent.
pub(super) fn subject(
    node: &OneNode,
    path: &Path,
    key: &str,
    budget: &mut Budget,
    live: &dyn Fn() -> bool,
) -> Result<Option<Subject>, TrustedWorkflowFailure> {
    let event = read_json(&path.join("event.json"), 192 * 1024, budget, live)?;
    let event = object(&event)?;
    equal_text(event, "event_id", key)?;
    equal_text(event, "dispatch_id", &key[..32])?;
    equal_text(
        event,
        "custody_directory_hex",
        &hex(path.as_os_str().as_bytes()),
    )?;
    for name in ["tenant_id", "repository_id", "repository_incarnation"] {
        text(event, name)?;
    }
    if scope(node, event).is_err() {
        return Ok(None);
    }
    let subject = match text(event, "profile")? {
        "latest-canonical-pull-request-merge-v1" | "latest-canonical-queue-head-merge-v1" => {
            object(
                event
                    .get("merge_candidate")
                    .ok_or_else(|| invalid("missing original candidate binding"))?,
            )?
        }
        _ => event,
    };
    let commit = GitOid::from_hex(node.object_format(), text(subject, "commit")?)
        .map_err(|_| invalid("invalid watch source commit"))?;
    if commit.is_zero() {
        return Err(invalid("zero watch source commit"));
    }
    Ok(Some(Subject {
        reference: RefName::try_new(&unhex(text(subject, "ref_hex")?, 4096)?)
            .map_err(|_| invalid("invalid watch reference"))?,
        workflow_directory: path_bytes(text(event, "workflow_directory_hex")?)?,
        commit,
    }))
}

pub(super) fn dispatch(
    node: &OneNode,
    reference: &RefName,
    workflow_directory: &[u8],
    path: &Path,
    key: &str,
    sources: &Sources,
    budget: &mut Budget,
    live: &dyn Fn() -> bool,
) -> Result<Dispatch, TrustedWorkflowFailure> {
    let event = read_json(&path.join("event.json"), 192 * 1024, budget, live)?;
    let event = object(&event)?;
    scope(node, event)?;
    equal_text(event, "event_id", key)?;
    equal_text(event, "dispatch_id", &key[..32])?;
    equal_text(event, "workflow_directory_hex", &hex(workflow_directory))?;
    equal_text(
        event,
        "custody_directory_hex",
        &hex(path.as_os_str().as_bytes()),
    )?;
    let profile = text(event, "profile")?;
    let (trigger, candidate) = match profile {
        "latest-canonical-ref-update-v1" => ("push", false),
        "ordered-canonical-branch-update-v1" | "ordered-canonical-pull-request-head-v1" => {
            let tip = GitOid::from_hex(node.object_format(), text(event, "observed_ref_tip")?)
                .map_err(|_| invalid("invalid observed branch tip"))?;
            if !reference.as_bytes().starts_with(b"refs/heads/")
                || tip.is_zero()
                || tip == sources.commit
            {
                return Err(invalid("invalid ordered branch settlement"));
            }
            (
                if profile == "ordered-canonical-pull-request-head-v1" {
                    "pull_request"
                } else {
                    "push"
                },
                false,
            )
        }
        "latest-canonical-tag-update-v1" => {
            if !reference.as_bytes().starts_with(b"refs/tags/") {
                return Err(invalid("tag settlement names a non-tag reference"));
            }
            let tip = GitOid::from_hex(node.object_format(), text(event, "tag_tip")?)
                .map_err(|_| invalid("invalid original tag tip"))?;
            if tip.is_zero() {
                return Err(invalid("zero original tag tip"));
            }
            match event.get("previous_tag_tip") {
                Some(Value::Null) => {}
                Some(value) => {
                    let previous = value
                        .text()
                        .ok_or_else(|| invalid("invalid prior tag tip"))?;
                    let previous = GitOid::from_hex(node.object_format(), previous)
                        .map_err(|_| invalid("invalid prior tag tip"))?;
                    if previous.is_zero() {
                        return Err(invalid("zero prior tag tip"));
                    }
                }
                None => return Err(invalid("missing prior tag binding")),
            }
            ("push", false)
        }
        "latest-canonical-pull-request-head-v1" => ("pull_request", false),
        "latest-canonical-pull-request-merge-v1" | "latest-canonical-queue-head-merge-v1" => {
            ("pull_request", true)
        }
        _ => return Err(invalid("unsupported watch settlement profile")),
    };
    let subject = if candidate {
        object(
            event
                .get("merge_candidate")
                .ok_or_else(|| invalid("missing original candidate binding"))?,
        )?
    } else {
        event
    };
    equal_text(subject, "commit", &sources.commit.to_string())?;
    equal_text(subject, "ref_hex", &hex(reference.as_bytes()))?;
    let run_id = bytes::<16>(&key[..32])?;
    let directory = PrivateDirectory::open(&path.join(format!("dispatch-{}", hex(&run_id))))?;
    let (document, identity) = read_json_with_identity(
        &directory.path.join("dispatch.json"),
        1024 * 1024,
        budget,
        live,
    )?;
    let plan = object(&document)?;
    scope(node, plan)?;
    schema(plan)?;
    equal_text(plan, "type", "trusted_workflow_dispatch_plan")?;
    equal_text(plan, "event", trigger)?;
    equal_text(plan, "run_id", &hex(&run_id))?;
    equal_text(
        plan,
        "run_directory_hex",
        &hex(directory.path.as_os_str().as_bytes()),
    )?;
    equal_text(plan, "source_ref_hex", &hex(reference.as_bytes()))?;
    equal_text(plan, "source_commit", &sources.commit.to_string())?;
    equal_text(plan, "object_format", node.object_format().as_str())?;
    equal_text(plan, "workflow_directory_hex", &hex(workflow_directory))?;
    let tag = profile == "latest-canonical-tag-update-v1";
    if tag {
        equal_text(plan, "source_tag_tip", text(event, "tag_tip")?)?;
        equal_text(plan, "source_head", text(event, "observed_head")?)?;
    } else if plan.contains_key("source_tag_tip") {
        return Err(invalid("non-tag watch dispatch contains a tag tip"));
    }
    if matches!(
        profile,
        "ordered-canonical-branch-update-v1" | "ordered-canonical-pull-request-head-v1"
    ) {
        equal_text(plan, "source_head", text(event, "observed_head")?)?;
    }
    if plan.contains_key("candidate")
        || plan.contains_key("merge")
        || plan
            .get("input_kind")
            .is_some_and(|kind| kind.text() != Some("canonical"))
    {
        return Err(invalid(
            "watch dispatch must select admitted canonical input",
        ));
    }
    let definitions = array(plan, "workflows")?;
    if definitions.len() > MAX_WORKFLOWS {
        return Err(invalid("watch dispatch workflow bound exceeded"));
    }
    match (
        sources
            .terminal
            .is_some_and(|terminal| terminal.is_definition_limit()),
        plan.get("dispatch_refusal"),
    ) {
        (true, Some(refusal))
            if matches!(
                profile,
                "latest-canonical-ref-update-v1"
                    | "ordered-canonical-branch-update-v1"
                    | "latest-canonical-pull-request-head-v1"
                    | "ordered-canonical-pull-request-head-v1"
            ) && reference.as_bytes().starts_with(b"refs/heads/")
                && definitions.is_empty() =>
        {
            let refusal = object(refusal)?;
            equal_text(refusal, "code", WORKFLOW_DEFINITION_LIMIT)?;
            let maximum = refusal.get("maximum").and_then(Value::unsigned);
            let observed = refusal.get("observed").and_then(Value::unsigned);
            if maximum != Some(MAX_WORKFLOWS as u64)
                || !observed.is_some_and(|count| {
                    count > MAX_WORKFLOWS as u64 && count <= SOURCE_LIMITS.max_entries as u64
                })
            {
                return Err(invalid("invalid watch definition limit refusal"));
            }
            equal_text(plan, "source_head", text(event, "observed_head")?)?;
        }
        (false, None) => {}
        _ => {
            return Err(invalid(
                "watch dispatch refusal differs from its terminal record",
            ));
        }
    }
    match (
        sources
            .terminal
            .is_some_and(|terminal| terminal.is_definition_refusal()),
        plan.get("definition_refusal"),
    ) {
        (true, Some(refusal))
            if !candidate
                && (tag || reference.as_bytes().starts_with(b"refs/heads/"))
                && definitions.is_empty() =>
        {
            let refusal = object(refusal)?;
            let path = path_bytes(text(refusal, "path_hex")?)?;
            let blob = GitOid::from_hex(node.object_format(), text(refusal, "blob")?)
                .map_err(|_| invalid("invalid refused workflow blob"))?;
            let diagnostic = text(refusal, "diagnostic_hex")?;
            match refusal.get("code") {
                // Original v2 branch plans predate typed compiler diagnostics.
                None if trigger == "push" && !tag => {}
                Some(code)
                    if matches!(
                        code.text(),
                        Some(
                            "unsupported_runner"
                                | "invalid_utf8"
                                | "workflow_compile_refused"
                                | WORKFLOW_DEFINITION_SYMLINK
                        )
                    ) => {}
                _ => return Err(invalid("invalid watch definition refusal code")),
            }
            if !workflow_child(&path, workflow_directory)
                || blob.is_zero()
                || diagnostic.len() > 2048
                || diagnostic.len() % 2 != 0
                || diagnostic.is_empty()
                || !diagnostic
                    .bytes()
                    .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
            {
                return Err(invalid("invalid watch definition refusal"));
            }
            equal_text(plan, "source_head", text(event, "observed_head")?)?;
        }
        (false, None) => {}
        _ => {
            return Err(invalid(
                "watch definition refusal differs from its terminal record",
            ));
        }
    }
    let mut selected = Vec::new();
    let mut previous: Option<Vec<u8>> = None;
    let mut seen = BTreeSet::new();
    for definition in definitions {
        checkpoint(live)?;
        let definition = object(definition)?;
        let path = path_bytes(text(definition, "path_hex")?)?;
        if !workflow_child(&path, workflow_directory)
            || previous.as_ref().is_some_and(|previous| previous >= &path)
        {
            return Err(invalid("watch workflow order or direct path differs"));
        }
        previous = Some(path.clone());
        let run = bytes::<16>(text(definition, "run_id")?)?;
        if run != child_id(run_id, trigger, &path) || !seen.insert(run) || run == [0; 16] {
            return Err(invalid("watch workflow child identity differs"));
        }
        let blob = GitOid::from_hex(node.object_format(), text(definition, "blob")?)
            .map_err(|_| invalid("watch workflow native identity invalid"))?;
        if blob.is_zero() {
            return Err(invalid("zero watch workflow identity"));
        }
        selected.push(Definition {
            run,
            path,
            blob,
            graph: bytes::<32>(text(definition, "graph_sha256")?)?,
            selected: boolean(definition, "selected")?,
        });
    }
    Ok(Dispatch {
        directory,
        identity,
        document,
        definitions: selected,
    })
}

pub(super) fn marker(
    node: &OneNode,
    reference: &RefName,
    child: &Path,
    dispatch: &Dispatch,
    definition: &Definition,
    run: &Run,
    commit: GitOid,
    budget: &mut Budget,
    live: &dyn Fn() -> bool,
) -> Result<Value, TrustedWorkflowFailure> {
    let marker = read_json(
        &child.join("attempt.json"),
        super::journal::MAX_MARKER,
        budget,
        live,
    )?;
    let fields = object(&marker)?;
    scope(node, fields)?;
    schema(fields)?;
    equal_text(fields, "type", "trusted_workflow_attempt")?;
    equal_text(fields, "state", "started")?;
    equal_text(fields, "run_id", &hex(&run.run))?;
    equal_text(
        fields,
        "run_directory_hex",
        &hex(child.as_os_str().as_bytes()),
    )?;
    equal_text(fields, "source_ref_hex", &hex(reference.as_bytes()))?;
    equal_text(fields, "source_commit", &commit.to_string())?;
    equal_text(fields, "executed_commit", &commit.to_string())?;
    equal_text(fields, "object_format", node.object_format().as_str())?;
    equal_text(fields, "input_kind", "canonical")?;
    equal_text(fields, "workflow_blob", &definition.blob.to_string())?;
    equal_text(fields, "workflow_path_hex", &hex(&definition.path))?;
    if fields.get("candidate") != Some(&Value::Null) || fields.get("merge") != Some(&Value::Null) {
        return Err(invalid(
            "watch child is not an admitted canonical execution",
        ));
    }
    let plan = object(&dispatch.document)?;
    for field in [
        "source_head",
        "source_rcr",
        "source_tree",
        "source_tag_tip",
        "read_prefixes_hex",
        "artifact_contract",
    ] {
        if fields.get(field) != plan.get(field) {
            return Err(invalid("watch child differs from original dispatch inputs"));
        }
    }
    equal_text(fields, "executed_tree", text(fields, "source_tree")?)?;
    let execution = object(
        fields
            .get("execution_plan")
            .ok_or_else(|| invalid("missing original execution plan"))?,
    )?;
    if !array(execution, "jobs")?.is_empty() || boolean(execution, "succeeded")? {
        return Err(invalid(
            "original watch attempt marker is not an unexecuted plan",
        ));
    }
    Ok(marker)
}

fn read_json(
    path: &Path,
    maximum: usize,
    budget: &mut Budget,
    live: &dyn Fn() -> bool,
) -> Result<Value, TrustedWorkflowFailure> {
    read_json_with_identity(path, maximum, budget, live).map(|(value, _)| value)
}

fn read_json_with_identity(
    path: &Path,
    maximum: usize,
    budget: &mut Budget,
    live: &dyn Fn() -> bool,
) -> Result<(Value, [u8; 32]), TrustedWorkflowFailure> {
    checkpoint(live)?;
    let bytes = read_private(path, maximum.min(budget.metadata))?;
    budget.metadata = budget
        .metadata
        .checked_sub(bytes.len())
        .ok_or_else(|| invalid("watch settlement metadata limit exceeded"))?;
    let value = json::parse_with(
        &bytes,
        json::Limits {
            input: maximum,
            depth: 16,
            nodes: 16_384,
            items: 1024,
            string: 256 * 1024,
        },
    )
    .map_err(|_| invalid("invalid bounded watch custody JSON"))?;
    checkpoint(live)?;
    Ok((value, sha256_digest(&bytes)))
}

fn scope(node: &OneNode, fields: &Object) -> Result<(), TrustedWorkflowFailure> {
    equal_text(fields, "tenant_id", &node.tenant_id().to_string())?;
    equal_text(fields, "repository_id", &node.repository_id().to_string())?;
    equal_text(
        fields,
        "repository_incarnation",
        &node.repository_incarnation_id().to_string(),
    )
}

fn schema(fields: &Object) -> Result<(), TrustedWorkflowFailure> {
    if fields.get("schema_version").and_then(Value::unsigned) != Some(1) {
        return Err(invalid("unsupported watch custody schema"));
    }
    Ok(())
}

pub(super) fn object(value: &Value) -> Result<&Object, TrustedWorkflowFailure> {
    value
        .object()
        .ok_or_else(|| invalid("watch custody object missing"))
}
pub(super) fn text<'a>(fields: &'a Object, name: &str) -> Result<&'a str, TrustedWorkflowFailure> {
    fields
        .get(name)
        .and_then(Value::text)
        .ok_or_else(|| invalid("watch custody text missing"))
}
pub(super) fn equal_text(
    fields: &Object,
    name: &str,
    expected: &str,
) -> Result<(), TrustedWorkflowFailure> {
    if text(fields, name)? == expected {
        Ok(())
    } else {
        Err(invalid("watch custody binding differs"))
    }
}
fn array<'a>(fields: &'a Object, name: &str) -> Result<&'a [Value], TrustedWorkflowFailure> {
    match fields.get(name) {
        Some(Value::Array(values)) => Ok(values),
        _ => Err(invalid("watch custody array missing")),
    }
}
fn boolean(fields: &Object, name: &str) -> Result<bool, TrustedWorkflowFailure> {
    match fields.get(name) {
        Some(Value::Bool(value)) => Ok(*value),
        _ => Err(invalid("watch custody boolean missing")),
    }
}
fn bytes<const N: usize>(text: &str) -> Result<[u8; N], TrustedWorkflowFailure> {
    if text.len() != 2 * N {
        return Err(invalid("watch custody identity length differs"));
    }
    let mut bytes = [0; N];
    for (index, pair) in text.as_bytes().as_chunks::<2>().0.iter().enumerate() {
        bytes[index] = (digit(pair[0])? << 4) | digit(pair[1])?;
    }
    Ok(bytes)
}
pub(super) fn unhex(text: &str, maximum: usize) -> Result<Vec<u8>, TrustedWorkflowFailure> {
    if text.is_empty() || text.len() > 2 * maximum || !text.len().is_multiple_of(2) {
        return Err(invalid("watch custody path length invalid"));
    }
    let mut bytes = Vec::with_capacity(text.len() / 2);
    for pair in text.as_bytes().as_chunks::<2>().0 {
        bytes.push((digit(pair[0])? << 4) | digit(pair[1])?);
    }
    Ok(bytes)
}
fn path_bytes(text: &str) -> Result<Vec<u8>, TrustedWorkflowFailure> {
    let bytes = unhex(text, 4096)?;
    fgit_treefs::TreePath::parse_default(&bytes)
        .map_err(|_| invalid("watch custody path invalid"))?;
    Ok(bytes)
}
const fn digit(byte: u8) -> Result<u8, TrustedWorkflowFailure> {
    match byte {
        b'0'..=b'9' => Ok(byte - b'0'),
        b'a'..=b'f' => Ok(byte - b'a' + 10),
        _ => Err(invalid("watch custody hex is not canonical")),
    }
}
