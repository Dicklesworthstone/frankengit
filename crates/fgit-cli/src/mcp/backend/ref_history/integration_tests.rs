//! Actual MCP dispatch over reopened native decision history, without a Git subprocess.
#[path = "../../../../../fgit-node/tests/ref_history/support.rs"]
mod native;

use super::*;
use crate::mcp::protocol::{ReadTools, Server};
use fgit_types::{HeadGeneration, RepositorySequence, RootLayoutVersion};

struct Fixture {
    _root: native::Scratch,
    options: Options,
    reference: RefName,
    base: fgit_types::GitOid,
    child: fgit_types::GitOid,
}
impl Fixture {
    fn new(format: GitHashAlgorithm) -> Self {
        let root = native::Scratch::new();
        let (node, base, child, _) = native::fixture_with_layout(
            &root,
            format,
            RootLayoutVersion::AuthorityBoundObjectClosureMerkleV2,
        );
        let reference = RefName::try_new(b"refs/heads/mcp-recover-\xff").unwrap();
        for (mut command, key) in [
            (
                native::create("refs/heads/topic", base),
                "mcp-history-create",
            ),
            (
                native::update("refs/heads/topic", base, child),
                "mcp-history-update",
            ),
            (
                native::delete("refs/heads/topic", child),
                "mcp-history-delete",
            ),
        ] {
            command.name = reference.clone();
            native::accepted(native::apply(&node, &[command], key));
        }
        let options = Options {
            storage: node.storage_root().to_owned(),
            tenant: node.tenant_id(),
            repository: node.repository_id(),
            format,
            incarnation: Some(node.repository_incarnation_id()),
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
        };
        node.shutdown().unwrap();
        Self {
            _root: root,
            options,
            reference,
            base,
            child,
        }
    }
    fn args(&self, limit: u64) -> Object {
        object([
            ("ref_hex", text(hex(self.reference.as_bytes()))),
            ("limit", json::number(limit)),
        ])
        .object()
        .unwrap()
        .clone()
    }
}
fn server(backend: &mut NodeTools) -> Server {
    let mut server = Server::new(backend).unwrap();
    server.receive(backend, br#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"ref-history-test","version":"1"}}}"#).unwrap();
    assert!(
        server
            .receive(
                backend,
                br#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#,
            )
            .is_none()
    );
    server
}
fn invoke(server: &mut Server, backend: &mut NodeTools, id: u64, args: Object) -> Object {
    let call = object([
        ("jsonrpc", text("2.0")),
        ("id", json::number(id)),
        ("method", text("tools/call")),
        (
            "params",
            object([("name", text(NAME)), ("arguments", Value::Object(args))]),
        ),
    ]);
    let response = server
        .receive(backend, call.encode(8192).unwrap().as_bytes())
        .unwrap();
    let result = response.object().unwrap()["result"].object().unwrap();
    assert_eq!(result["isError"], Value::Bool(false), "{response:?}");
    result["structuredContent"].object().unwrap().clone()
}
fn rows(result: &Object) -> &[Value] {
    let Value::Array(rows) = &result["entries"] else {
        panic!("entries");
    };
    rows
}
fn tip<'a>(row: &'a Value, key: &str) -> Option<&'a str> {
    row.object().unwrap()[key].text()
}

#[test]
fn mcp_deleted_reference_history_pages_reopen_and_keep_exact_snapshot_custody() {
    for format in [GitHashAlgorithm::Sha1, GitHashAlgorithm::Sha256] {
        let fixture = Fixture::new(format);
        let mut backend = NodeTools::open(fixture.options.clone()).unwrap();
        let before = native::snapshot(&backend.node).basis().id();
        assert!(backend.tools().iter().any(|tool| tool.name == NAME));
        assert!(!backend.is_mutation(NAME));
        let mut protocol = server(&mut backend);
        let first = invoke(&mut protocol, &mut backend, 2, fixture.args(2));
        assert_eq!(
            first["reference_hex"].text(),
            Some(hex(fixture.reference.as_bytes()).as_str())
        );
        assert_eq!(rows(&first).len(), 2);
        assert_eq!(
            tip(&rows(&first)[0], "old"),
            Some(fixture.child.to_string().as_str())
        );
        assert_eq!(tip(&rows(&first)[0], "new"), None);
        assert_eq!(
            tip(&rows(&first)[1], "old"),
            Some(fixture.base.to_string().as_str())
        );
        assert_eq!(
            tip(&rows(&first)[1], "new"),
            Some(fixture.child.to_string().as_str())
        );
        assert_eq!(first["history_complete"], Value::Bool(false));
        assert_eq!(native::snapshot(&backend.node).basis().id(), before);
        backend.close().unwrap();

        let mut backend = NodeTools::open(fixture.options.clone()).unwrap();
        let mut continuation = fixture.args(2);
        continuation.insert(
            "before_decision".into(),
            first["next_before_decision"].clone(),
        );
        continuation.insert("expected_head".into(), first["snapshot_token"].clone());
        let mut protocol = server(&mut backend);
        let second = invoke(&mut protocol, &mut backend, 2, continuation.clone());
        assert_eq!(rows(&second).len(), 1);
        assert_eq!(tip(&rows(&second)[0], "old"), None);
        assert_eq!(
            tip(&rows(&second)[0], "new"),
            Some(fixture.base.to_string().as_str())
        );
        assert_eq!(second["snapshot_token"], first["snapshot_token"]);
        assert_eq!(second["source_generation"], first["source_generation"]);
        assert_eq!(second["next_before_decision"], Value::Null);
        assert_eq!(second["history_complete"], Value::Bool(true));

        let mut wide = fixture.args(100);
        wide.insert("before_decision".into(), text(u64::MAX.to_string()));
        wide.insert("expected_head".into(), first["snapshot_token"].clone());
        assert_eq!(rows(&invoke(&mut protocol, &mut backend, 3, wide)).len(), 3);
        for field in ["max_history_edges", "max_decisions", "max_ref_state_bytes"] {
            let mut limited = fixture.args(100);
            limited.insert(field.into(), json::number(1));
            assert_eq!(
                backend.call(NAME, &limited).unwrap_err().code,
                "ref_history_limit_exceeded"
            );
        }
        assert_eq!(native::snapshot(&backend.node).basis().id(), before);

        native::accepted(native::apply(
            &backend.node,
            &[native::create("refs/heads/later", fixture.base)],
            "mcp-history-authority-moved",
        ));
        assert_eq!(
            backend.call(NAME, &continuation).unwrap_err().code,
            "source_snapshot_moved"
        );
        assert_eq!(
            rows(&invoke(&mut protocol, &mut backend, 4, fixture.args(100))).len(),
            3
        );
        backend.close().unwrap();
    }
}

#[test]
fn mcp_ref_history_requires_its_trusted_local_source_launch_boundary() {
    let fixture = Fixture::new(GitHashAlgorithm::Sha256);
    let mut backend = NodeTools::open(fixture.options.clone()).unwrap();
    let before = native::snapshot(&backend.node).basis().id();
    backend.options.source = false;
    assert!(!backend.tools().iter().any(|tool| tool.name == NAME));
    assert_eq!(
        backend.call(NAME, &Object::new()).unwrap_err().code,
        "tool_not_granted"
    );
    backend.options.source = true;
    backend.options.agent_token_file = Some("/unused/sponsored-token".into());
    assert!(!backend.tools().iter().any(|tool| tool.name == NAME));
    // Closed sponsored dispatch refuses before looking up even this absent file.
    assert_eq!(
        backend.call(NAME, &Object::new()).unwrap_err().code,
        "tool_not_granted"
    );
    // A direct adapter call must not bypass the same boundary.
    assert_eq!(
        call(&backend, &fixture.args(10)).unwrap_err().code,
        "tool_not_granted"
    );
    backend.options.agent_token_file = None;
    assert!(backend.call(NAME, &fixture.args(10)).is_ok());
    assert_eq!(native::snapshot(&backend.node).basis().id(), before);
    backend.close().unwrap();
}

#[test]
fn renderer_keeps_full_width_positions_and_refuses_cancellation_or_invalid_pages() {
    let fixture = Fixture::new(GitHashAlgorithm::Sha256);
    let backend = NodeTools::open(fixture.options.clone()).unwrap();
    let query = parse(&fixture.args(100), GitHashAlgorithm::Sha256).unwrap();
    let mut page = native::read(&backend.node, &query.reference, query.native).unwrap();
    // Synthetic rendering boundary only: these positions are not native history evidence.
    let wide = (1_u64 << 53) + 1;
    page.source_generation = HeadGeneration::try_new(wide).unwrap();
    page.entries[0].decision_sequence = DecisionSequence::try_new(u64::MAX).unwrap();
    page.entries[0].repository_sequence = RepositorySequence::try_new(wide).unwrap();
    let result = render(&backend, &query, &page, &|| true).unwrap();
    let result = result.object().unwrap();
    assert_eq!(
        result["source_generation"].text(),
        Some(wide.to_string().as_str())
    );
    assert_eq!(
        rows(result)[0].object().unwrap()["decision_sequence"].text(),
        Some(u64::MAX.to_string().as_str())
    );
    assert_eq!(
        rows(result)[0].object().unwrap()["repository_sequence"].text(),
        Some(wide.to_string().as_str())
    );
    assert_eq!(
        render(&backend, &query, &page, &|| false).unwrap_err().code,
        "ref_history_cancelled"
    );
    page.entries.swap(0, 1);
    assert_eq!(
        render(&backend, &query, &page, &|| true).unwrap_err().code,
        "invalid_ref_history_page"
    );
    backend.close().unwrap();
}
