//! Real MCP dispatch over reopened native commits, without a search index.
use super::super::super::super::protocol::Server;
use super::*;
use fgit_admission::{
    AdmissionContext, AdmissionLimits, PermittedObjectClosure, SourceImportOrigin,
    SourceImportReceipt, SourceRefUpdate, ValidatedClosure, permitted_object_closure_root,
    validate_source_import,
};
use fgit_authority::IdempotencyKey;
use fgit_pack::{EntryKind, object_type_from_base_entry};
use fgit_types::{DecisionOutcome, HeadGeneration, PrincipalId, RepositoryId, TenantId};
use std::{
    collections::BTreeSet,
    fmt::Write as _,
    path::PathBuf,
    sync::atomic::{AtomicU64, Ordering},
};

struct Fixture(PathBuf);
impl Fixture {
    fn new() -> Self {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let path = std::env::temp_dir().join(format!(
            "fg-mcp-message-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        std::fs::create_dir(&path).unwrap();
        Self(path)
    }
    fn options(&self, format: GitHashAlgorithm) -> Options {
        Options {
            storage: self.0.join("node"),
            tenant: TenantId::from_bytes([0xe4; 16]),
            repository: RepositoryId::from_bytes([0xe5; 16]),
            format,
            incarnation: None,
            issues: false,
            discussions: false,
            pulls: false,
            source: true,
            writes: Default::default(),
            outcomes: false,
            principal: None,
            queues: Default::default(),
            agent_context: false,
            artifacts: false,
            artifact_root: None,
            agent_token_file: None,
            max_messages: 32,
            index_maintenance: None,
        }
    }
}
impl Drop for Fixture {
    fn drop(&mut self) {
        std::fs::remove_dir_all(&self.0).unwrap();
    }
}

fn authority(node: &OneNode) -> RepositoryAuthorityHeadId {
    node.runtime()
        .block_on(node.materialize_admission_in(&node.request_context()))
        .unwrap()
        .basis()
        .id()
}
fn seed(options: &mut Options, reference: &RefName) -> Vec<GitOid> {
    let (mut node, _) = OneNode::init(
        NodeConfig::new(options.storage.clone(), options.tenant, options.repository)
            .with_object_format(options.format)
            .with_worker_threads(2),
    )
    .unwrap();
    node.bring_into_service(HeadGeneration::FIRST).unwrap();
    let tree = node
        .put_git_object(
            object_type_from_base_entry(EntryKind::Tree).unwrap(),
            vec![],
        )
        .unwrap()
        .identity();
    let mut objects = BTreeSet::from([tree]);
    let mut commits = Vec::new();
    for message in [
        b"fix root\n\xff".as_slice(),
        b"intermediate",
        b"fix second\n\xff",
        b"release",
    ] {
        let mut body = format!("tree {tree}\n");
        if let Some(parent) = commits.last() {
            writeln!(body, "parent {parent}").unwrap();
        }
        body.push_str(
            "author HeaderNeedle <a@invalid> 1 +0000\ncommitter C <c@invalid> 1 +0000\n\n",
        );
        let body = [body.into_bytes(), message.to_vec()].concat();
        let id = node
            .put_git_object(
                object_type_from_base_entry(EntryKind::Commit).unwrap(),
                body,
            )
            .unwrap()
            .identity();
        objects.insert(id);
        commits.push(id);
    }
    let zero =
        GitOid::from_hex(options.format, &"0".repeat(options.format.digest_len() * 2)).unwrap();
    let imported = validate_source_import(
        &[SourceRefUpdate {
            old: zero,
            new: *commits.last().unwrap(),
            ref_name: reference.as_bytes().to_vec(),
        }],
        &SourceImportReceipt {
            object_format: options.format,
            object_count: u32::try_from(objects.len()).unwrap(),
            delete_only: false,
            origin: SourceImportOrigin::LocalGitDirectory,
        },
        ValidatedClosure {
            object_closure_root: permitted_object_closure_root(&PermittedObjectClosure::new(
                objects.clone(),
            ))
            .unwrap(),
            objects,
        },
    )
    .unwrap();
    let result = node
        .runtime()
        .block_on(node.admit_validated_source_import_durable_in(
            &node.request_context(),
            &AdmissionContext {
                head_key: node.authority_head_key().clone(),
                tenant_id: options.tenant,
                repository_id: options.repository,
                principal_id: PrincipalId::from_bytes([0xe6; 16]),
                idempotency_key: IdempotencyKey::new(b"message-search-fixture".to_vec()).unwrap(),
                object_format: options.format,
            },
            &imported,
            AdmissionLimits::default(),
        ))
        .unwrap();
    assert!(
        result
            .commands
            .iter()
            .all(|command| matches!(command.terminal.outcome, DecisionOutcome::Committed { .. }))
    );
    options.incarnation = Some(node.repository_incarnation_id());
    node.shutdown().unwrap();
    commits
}
fn initialize(backend: &mut NodeTools) -> Server {
    let mut server = Server::new(backend).unwrap();
    server.receive(backend, br#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"message-search-test","version":"1"}}}"#).unwrap();
    assert!(
        server
            .receive(
                backend,
                br#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#
            )
            .is_none()
    );
    server
}
fn invoke(server: &mut Server, backend: &mut NodeTools, id: u64, arguments: Object) -> Value {
    let request = object([
        ("jsonrpc", text("2.0")),
        ("id", json::number(id)),
        ("method", text("tools/call")),
        (
            "params",
            object([("name", text(LOG)), ("arguments", Value::Object(arguments))]),
        ),
    ]);
    server
        .receive(backend, request.encode(8192).unwrap().as_bytes())
        .unwrap()
}
fn result(response: &Value) -> &Object {
    let result = response.object().unwrap()["result"].object().unwrap();
    assert_eq!(result["isError"], Value::Bool(false), "{response:?}");
    result["structuredContent"].object().unwrap()
}
fn ids(result: &Object) -> Vec<String> {
    let Value::Array(rows) = &result["commits"] else {
        panic!("commits")
    };
    rows.iter()
        .map(|row| row.object().unwrap()["id"].text().unwrap().to_owned())
        .collect()
}

#[test]
fn mcp_message_search_reads_native_history_and_continues_matching_pages_after_reopen() {
    for format in [GitHashAlgorithm::Sha1, GitHashAlgorithm::Sha256] {
        let fixture = Fixture::new();
        let mut options = fixture.options(format);
        let reference = RefName::try_new(b"refs/heads/messages-\xff").unwrap();
        let commits = seed(&mut options, &reference);
        let mut backend = NodeTools::open(options.clone()).unwrap();
        let before = authority(&backend.node);
        let mut protocol = initialize(&mut backend);
        let mut arguments = args();
        arguments.remove("reference");
        arguments.insert("reference_hex".into(), text(hex(reference.as_bytes())));
        arguments.insert("limit".into(), json::number(1));
        let first = invoke(&mut protocol, &mut backend, 2, arguments.clone());
        let first = result(&first);
        assert_eq!(ids(first), vec![commits[2].to_string()]);
        assert_eq!(first["source_commit"], text(commits[3].to_string()));
        assert_eq!(first["total_commits"], text("2"));
        assert_eq!(first["next_after"], text("1"));
        assert_eq!(first["message_contains_hex"], text("666978"));
        let pin = first["snapshot_token"].clone();
        assert_eq!(authority(&backend.node), before);
        backend.close().unwrap();
        let mut backend = NodeTools::open(options).unwrap();
        let mut protocol = initialize(&mut backend);
        arguments.insert("after".into(), text("1"));
        assert!(backend.call(LOG, &arguments).is_err());
        arguments.insert("expected_head".into(), pin);
        let last = invoke(&mut protocol, &mut backend, 2, arguments.clone());
        let last = result(&last);
        assert_eq!(ids(last), vec![commits[0].to_string()]);
        assert_eq!(last["complete"], Value::Bool(true));
        assert_eq!(last["next_after"], Value::Null);
        arguments.insert("after".into(), text("2"));
        assert!(ids(backend.call(LOG, &arguments).unwrap().object().unwrap()).is_empty());
        arguments.insert("after".into(), text("3"));
        assert_eq!(
            backend.call(LOG, &arguments).unwrap_err().code,
            "range_outside_history"
        );
        arguments.remove("after");
        arguments.insert("message_contains".into(), text("HeaderNeedle"));
        assert_eq!(
            backend.call(LOG, &arguments).unwrap().object().unwrap()["total_commits"],
            text("0")
        );
        arguments.remove("message_contains");
        arguments.insert("message_contains_hex".into(), text("0aff"));
        assert_eq!(
            backend.call(LOG, &arguments).unwrap().object().unwrap()["total_commits"],
            text("2")
        );
        arguments.insert("max_commits".into(), json::number(2));
        assert_eq!(
            backend.call(LOG, &arguments).unwrap_err().code,
            "resource_limit"
        );
        arguments.remove("max_commits");
        arguments.insert("expected_commit".into(), text(commits[0].to_string()));
        assert_eq!(
            backend.call(LOG, &arguments).unwrap_err().code,
            "source_commit_moved"
        );
        arguments.remove("expected_commit");
        arguments.insert(
            "expected_head".into(),
            text(format!("alg:1:{}", "ab".repeat(32))),
        );
        assert_eq!(
            backend.call(LOG, &arguments).unwrap_err().code,
            "snapshot_moved"
        );
        arguments.remove("expected_head");
        arguments.insert("reference_hex".into(), text(hex(b"refs/heads/missing")));
        assert_eq!(
            backend.call(LOG, &arguments).unwrap_err().code,
            "reference_unavailable"
        );
        backend.options.source = false;
        backend.options.pulls = true;
        assert_eq!(
            backend.call(LOG, &arguments).unwrap_err().code,
            "tool_not_granted"
        );
        assert_eq!(authority(&backend.node), before);
        backend.close().unwrap();
    }
}

#[test]
fn first_parent_message_windows_continue_from_empty_and_matching_pages_after_reopen() {
    for format in [GitHashAlgorithm::Sha1, GitHashAlgorithm::Sha256] {
        let fixture = Fixture::new();
        let mut options = fixture.options(format);
        let reference = RefName::try_new(b"refs/heads/messages-\xff").unwrap();
        let commits = seed(&mut options, &reference);
        let mut arguments = object([
            ("reference_hex", text(hex(reference.as_bytes()))),
            ("first_parent", Value::Bool(true)),
            ("message_contains_hex", text("0aff")),
            ("scan_limit", json::number(1)),
            ("limit", json::number(1)),
        ])
        .object()
        .unwrap()
        .clone();
        let mut backend = NodeTools::open(options.clone()).unwrap();
        let before = authority(&backend.node);
        let mut protocol = initialize(&mut backend);
        let empty = invoke(&mut protocol, &mut backend, 2, arguments.clone());
        let empty = result(&empty);
        assert!(ids(empty).is_empty());
        assert_eq!(empty["profile"], text("first-parent-message-prefix-v1"));
        assert_eq!(empty["stop_reason"], text("scan_limit"));
        assert_eq!(empty["scanned_commits"], text("1"));
        assert_eq!(empty["source_commit"], text(commits[3].to_string()));
        assert_eq!(empty["reference_hex"], text(hex(reference.as_bytes())));
        assert!(!empty.contains_key("total_commits") && !empty.contains_key("next_after"));
        let cursor = empty["next_cursor"].clone();
        assert!(cursor.text().unwrap().starts_with("fgfpm1/"));
        backend.close().unwrap();

        let mut backend = NodeTools::open(options).unwrap();
        let mut protocol = initialize(&mut backend);
        arguments.insert("cursor".into(), cursor);
        let mut changed = arguments.clone();
        changed.insert("message_contains_hex".into(), text("0afe"));
        assert_eq!(
            backend.call(LOG, &changed).unwrap_err().code,
            "invalid_first_parent_message_cursor"
        );
        let first = invoke(&mut protocol, &mut backend, 2, arguments.clone());
        let first = result(&first);
        assert_eq!(ids(first), vec![commits[2].to_string()]);
        assert_eq!(first["stop_reason"], text("match_limit"));
        assert_eq!(first["visited_commits"], text("2"));
        assert_eq!(first["message_contains_hex"], text("0aff"));
        arguments.insert("cursor".into(), first["next_cursor"].clone());
        arguments.insert("scan_limit".into(), json::number(2));
        let last = invoke(&mut protocol, &mut backend, 3, arguments);
        let last = result(&last);
        assert_eq!(ids(last), vec![commits[0].to_string()]);
        assert_eq!(last["stop_reason"], text("root_reached"));
        assert_eq!(last["root_reached"], Value::Bool(true));
        assert_eq!(last["next_cursor"], Value::Null);
        assert_eq!(last["complete"], Value::Bool(true));
        assert_eq!(authority(&backend.node), before);
        backend.close().unwrap();
    }
}
