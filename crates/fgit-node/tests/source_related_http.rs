#![forbid(unsafe_code)]
//! Real HTTP -> canonical sponsored grants -> native cochange history.
//! Source objects, credential decisions, and authority state are persisted.

#[path = "source_http/support.rs"]
pub mod support;

use fgit_authority::IdempotencyKey;
use fgit_crypto::{GitObjectKind, git_object_id};
use fgit_forge::ExpectedVersion;
use fgit_forge::history::LogOptions;
use fgit_identity::agent::{
    AgentCredentialAction, AgentCredentialCommand, AgentCredentialGrant, SOURCE_HISTORY_READ,
    SOURCE_READ, SponsorKind, agent_credential_id,
};
use fgit_node::{LoopbackReceiveSession, OneNode};
use fgit_schema::json::{self, Value};
use fgit_types::{DecisionOutcome, GitHashAlgorithm, PrincipalId, RefName};
use std::time::{SystemTime, UNIX_EPOCH};
use support::*;

fn issue(node: &OneNode, token: &str, operations: u32, retry: &[u8]) {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let command = AgentCredentialCommand {
        id: agent_credential_id(token.as_bytes()).unwrap(),
        expected_version: ExpectedVersion::NewStream,
        action: AgentCredentialAction::Issue(AgentCredentialGrant {
            agent: PrincipalId::from_bytes([0x44; 16]),
            sponsor: OWNER,
            sponsor_kind: SponsorKind::Human,
            tenant: node.tenant_id(),
            repository: node.repository_id(),
            incarnation: node.repository_incarnation_id(),
            issued_at: now - 1,
            expires_at: now + 3600,
            operations,
        }),
    };
    let session =
        LoopbackReceiveSession::authenticated(OWNER, IdempotencyKey::new(retry.to_vec()).unwrap());
    let (_, terminal) = node
        .runtime()
        .block_on(node.admit_agent_credential_durable_in(
            &node.request_context(),
            &session,
            &command,
            Default::default(),
        ))
        .unwrap();
    assert!(matches!(
        terminal.outcome,
        DecisionOutcome::Committed { .. }
    ));
}

fn sponsored_post(client: &Endpoint, action: &str, bearer: &str, form: &str) -> Reply {
    let request = format!(
        "POST {}/api/v1/source/{action} HTTP/1.1\r\nHost: local\r\nAuthorization: Bearer {bearer}\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: {}\r\n\r\n{form}",
        client.route,
        form.len(),
    );
    let reply = exchange(client, request.as_bytes(), true);
    assert!(
        !reply.raw.contains(bearer),
        "credentials must not be reflected"
    );
    reply
}

fn decode(reply: &Reply) -> Value {
    json::parse_with(
        reply.body.as_bytes(),
        json::Limits {
            input: 1024 * 1024,
            depth: 16,
            nodes: 4096,
            items: 1024,
            string: 64 * 1024,
        },
    )
    .unwrap()
}

fn field<'a>(value: &'a Value, name: &str) -> &'a Value {
    &value.object().unwrap()[name]
}

fn rows(value: &Value) -> &[Value] {
    match value {
        Value::Array(values) => values,
        other => panic!("expected an array: {other:?}"),
    }
}

fn no_files(reply: &Reply, expected: u16) {
    status(reply, expected);
    assert!(!reply.body.contains("\"files\""));
    assert!(!reply.body.contains("\"witness_commits\""));
}

#[test]
fn related_http_preserves_exact_witnesses_pins_and_independent_history_grants_after_reopen() {
    for format in [GitHashAlgorithm::Sha1, GitHashAlgorithm::Sha256] {
        let root = Scratch::new();
        let config = root.config(format);
        let (node, main) = fixture(&root, format);
        let (old_head, history) = node
            .runtime()
            .block_on(node.read_commit_history_in(
                &node.request_context(),
                &RefName::try_new(b"refs/heads/main").unwrap(),
                &Default::default(),
                None,
                LogOptions::default(),
            ))
            .unwrap();
        assert_eq!(history.total_commits, 2);
        let old_id = old_head.as_internal_object_id();
        let old_pin = format!(
            "alg:{}:{}",
            old_id.algorithm().code_point(),
            hex(old_id.digest().as_bytes())
        );

        // The two otherwise identical credentials differ only in their read
        // operation. Issuing them moves authority while keeping the Git tip.
        let current_bearer = format!("fgagent_{}", "e".repeat(64));
        let history_bearer = format!("fgagent_{}", "f".repeat(64));
        issue(
            &node,
            &current_bearer,
            SOURCE_READ,
            b"related-current-grant",
        );
        issue(
            &node,
            &history_bearer,
            SOURCE_HISTORY_READ,
            b"related-history-grant",
        );
        let before = generation(&node);
        let credentials_path = root.0.join("credentials");
        let _ = credentials(&node, &credentials_path);
        let server = Server::start(node, &credentials_path, 11, true, false);
        let query = format!("{}&path_hex={}", common(format), hex(b"alpha.txt"));

        let source = sponsored_post(&server.client, "blob", &current_bearer, &query);
        status(&source, 200);
        assert!(source.body.contains(&hex(TEXT)));
        let refused = sponsored_post(&server.client, "related", &current_bearer, &query);
        no_files(&refused, 403);

        let complete = sponsored_post(&server.client, "related", &history_bearer, &query);
        status(&complete, 200);
        let document = decode(&complete);
        assert_eq!(field(&document, "type").text(), Some("source_related"));
        assert_eq!(
            field(&document, "profile").text(),
            Some("source-first-parent-cochange-v1")
        );
        assert_eq!(
            field(&document, "source_commit").text(),
            Some(main.to_string().as_str())
        );
        assert_eq!(
            field(&document, "source_tree").text(),
            Some(history.commits[0].tree.to_string().as_str())
        );
        assert_eq!(field(&document, "advisory"), &Value::Bool(true));
        assert_eq!(field(&document, "read_only"), &Value::Bool(true));
        assert_eq!(field(&document, "transaction_created"), &Value::Bool(false));
        assert_eq!(field(&document, "published"), &Value::Bool(false));
        assert_eq!(field(&document, "history_complete"), &Value::Bool(true));
        assert_eq!(field(&document, "results_truncated"), &Value::Bool(false));
        assert_eq!(field(&document, "analyzed_commits").unsigned(), Some(2));
        assert_eq!(field(&document, "visited_commits").unsigned(), Some(2));
        assert_eq!(field(&document, "total_related_files").unsigned(), Some(4));
        assert!(field(&document, "work_units").unsigned().unwrap() > 0);
        assert_eq!(
            field(&document, "seed_paths_hex"),
            &Value::Array(vec![Value::String(hex(b"alpha.txt"))])
        );
        let files = rows(field(&document, "files"));
        let expected = [
            (BINARY_PATH, BINARY, "100644"),
            (
                b"dir/nested.txt".as_slice(),
                b"needle in nested\n".as_slice(),
                "100644",
            ),
            (b"empty".as_slice(), b"".as_slice(), "100644"),
            (
                b"run".as_slice(),
                b"#!/bin/sh\nneedle\n".as_slice(),
                "100755",
            ),
        ];
        assert_eq!(files.len(), expected.len());
        for (file, (path, body, mode)) in files.iter().zip(expected) {
            assert_eq!(file.object().unwrap().len(), 5);
            assert_eq!(field(file, "path_hex").text(), Some(hex(path).as_str()));
            assert_eq!(
                field(file, "blob").text(),
                Some(
                    git_object_id(format, GitObjectKind::Blob, body)
                        .to_string()
                        .as_str()
                )
            );
            assert_eq!(field(file, "mode").text(), Some(mode));
            assert_eq!(field(file, "shared_commits").unsigned(), Some(1));
            assert_eq!(
                field(file, "witness_commits"),
                &Value::Array(vec![Value::String(main.to_string())])
            );
        }

        // Ordinary operator reads and chunked framing reach the same native
        // result. The canonical history credential also accepts exact pins.
        assert_eq!(post(&server.client, "related", 'a', &query, true), complete);
        let pin = token(&complete);
        assert_ne!(pin, old_pin);
        let pinned = format!("{query}&expected_head={pin}&expected_commit={main}");
        assert_eq!(
            sponsored_post(&server.client, "related", &history_bearer, &pinned),
            complete
        );

        // The stale head is real: only credential decisions intervened, and
        // the selected ref still has the same Git tip.
        let stale = sponsored_post(
            &server.client,
            "related",
            &history_bearer,
            &format!("{query}&expected_head={old_pin}&expected_commit={main}"),
        );
        no_files(&stale, 409);
        assert!(stale.body.contains("source_snapshot_moved"));
        let moved = sponsored_post(
            &server.client,
            "related",
            &history_bearer,
            &format!(
                "{query}&expected_head={pin}&expected_commit={}",
                history.commits[1].id
            ),
        );
        no_files(&moved, 409);
        assert!(moved.body.contains("source_commit_moved"));

        let prefix = sponsored_post(
            &server.client,
            "related",
            &history_bearer,
            &format!("{pinned}&limit=1"),
        );
        status(&prefix, 200);
        let prefix = decode(&prefix);
        assert_eq!(field(&prefix, "history_complete"), &Value::Bool(true));
        assert_eq!(field(&prefix, "results_truncated"), &Value::Bool(true));
        assert_eq!(field(&prefix, "total_related_files").unsigned(), Some(4));
        assert_eq!(rows(field(&prefix, "files")), &files[..1]);

        let window = sponsored_post(
            &server.client,
            "related",
            &history_bearer,
            &format!("{pinned}&max_commits=1"),
        );
        status(&window, 200);
        let window = decode(&window);
        assert_eq!(field(&window, "history_complete"), &Value::Bool(false));
        assert_eq!(field(&window, "results_truncated"), &Value::Bool(false));
        assert_eq!(field(&window, "analyzed_commits").unsigned(), Some(1));
        assert_eq!(field(&window, "visited_commits").unsigned(), Some(2));
        assert_eq!(field(&window, "files"), field(&document, "files"));

        no_files(
            &sponsored_post(
                &server.client,
                "related",
                &history_bearer,
                &format!("{pinned}&max_work_units=1"),
            ),
            413,
        );
        status(
            &sponsored_post(&server.client, "blob", &history_bearer, &query),
            403,
        );
        assert_eq!(server.finish().accepted_sessions(), 11);

        let node = reopen(&config);
        assert_eq!(generation(&node), before);
        let server = Server::start(node, &credentials_path, 1, true, false);
        assert_eq!(
            sponsored_post(&server.client, "related", &history_bearer, &pinned),
            complete
        );
        assert_eq!(server.finish().accepted_sessions(), 1);
        let node = reopen(&config);
        assert_eq!(generation(&node), before);
        node.shutdown().unwrap();
    }
}
