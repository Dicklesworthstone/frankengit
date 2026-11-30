//! Exact byte refs through the real credentialed HTTP search families.
use super::*;
use fgit_authority::{ExpectedOld, IdempotencyKey, ProposedNew, RefCommand};
use fgit_node::LoopbackReceiveSession;
use fgit_schema::json::{self, Value};
use std::io::{Read, Write};
use std::net::{Shutdown, TcpStream};
use std::time::Duration;

const RETRIEVAL: &str =
    "term_hex=5468696e67&symbol_name_hex=5468696e67&symbol_match=prefix&symbol_policy=required";
const SEARCHES: [(&str, &str); 8] = [
    ("search-regex", "pattern_hex=5468696e67"),
    ("search-index", "term_hex=5468696e67"),
    ("search-symbols", "name_hex=5468696e67&match=prefix"),
    ("search-symbols-index", "name_hex=5468696e67&match=prefix"),
    ("search-initial", RETRIEVAL),
    ("context-initial", RETRIEVAL),
    ("agent-context", RETRIEVAL),
    ("search-progressive", RETRIEVAL),
];

fn branch(node: &OneNode, reference: &RefName, commit: GitOid) {
    let session = LoopbackReceiveSession::authenticated(
        OWNER,
        IdempotencyKey::new(b"source-search-byte-ref".to_vec()).unwrap(),
    );
    let command = RefCommand {
        name: reference.clone(),
        expected_old: ExpectedOld::Absent,
        proposed_new: ProposedNew::Update(commit),
        force: false,
    };
    let result = node
        .runtime()
        .block_on(node.admit_branch_updates_durable_in(
            &node.request_context(),
            &session,
            &[command],
            Default::default(),
        ))
        .unwrap();
    assert_eq!(result.commands.len(), 1);
    assert!(matches!(
        result.commands[0].terminal.outcome,
        DecisionOutcome::Committed { .. }
    ));
}

fn index_reference(node: &OneNode, reference: &RefName) {
    node.runtime()
        .block_on(node.build_source_index_local_in(
            &node.outbox_delivery_context(),
            reference,
            None,
            None,
            None,
            Default::default(),
        ))
        .unwrap();
    node.runtime()
        .block_on(node.build_source_symbol_index_local_in(
            &node.outbox_delivery_context(),
            reference,
            None,
            None,
            None,
            Default::default(),
        ))
        .unwrap();
}

// Successful progressive responses are deliberately close-delimited NDJSON;
// ordinary responses and parser refusals use the shared Content-Length helper.
fn search(client: &Endpoint, operation: &str, form: &str) -> Reply {
    if operation != "search-progressive" {
        return post(client, operation, 'a', form, true);
    }
    let bytes = request(
        client,
        "/api/v1/source/search-progressive",
        'a',
        &format!(
            "Content-Type: application/x-www-form-urlencoded\r\nContent-Length: {}\r\n",
            form.len()
        ),
        form.as_bytes(),
    );
    let mut socket = TcpStream::connect(client.address).unwrap();
    socket
        .set_read_timeout(Some(Duration::from_secs(60)))
        .unwrap();
    socket
        .set_write_timeout(Some(Duration::from_secs(60)))
        .unwrap();
    socket.write_all(&bytes).unwrap();
    socket.shutdown(Shutdown::Write).unwrap();
    let mut response = Vec::new();
    (&mut socket)
        .take(9 * 1024 * 1024)
        .read_to_end(&mut response)
        .unwrap();
    let raw = String::from_utf8(response).unwrap();
    assert_eq!(raw.matches("HTTP/1.1 ").count(), 1, "{raw}");
    let (head, body) = raw.split_once("\r\n\r\n").unwrap();
    let status = head.split_whitespace().nth(1).unwrap().parse().unwrap();
    assert!(
        head.contains("Content-Type: application/x-ndjson"),
        "{raw}"
    );
    assert!(!head.contains("Content-Length: "), "{raw}");
    Reply {
        status,
        body: body.to_owned(),
        raw,
    }
}

fn decode(body: &str) -> Value {
    json::parse_with(
        body.as_bytes(),
        json::Limits {
            input: 1024 * 1024,
            depth: 16,
            nodes: 65536,
            items: 16384,
            string: 1024 * 1024,
        },
    )
    .unwrap()
}

fn field<'a>(value: &'a Value, key: &str) -> &'a Value {
    &value.object().unwrap()[key]
}

fn answer(
    operation: &str,
    body: &str,
    reference: &RefName,
    commit: GitOid,
    scoped: bool,
) {
    assert!(body.contains("\"read_only\":true"), "{body}");
    if operation == "agent-context" {
        let document = decode(body);
        let sponsor = field(&document, "sponsor");
        assert_eq!(
            field(sponsor, "principal_id").text(),
            Some(OWNER.to_string().as_str())
        );
        assert_eq!(
            field(sponsor, "authentication").text(),
            Some("http-repository-read-credential")
        );
        let source = field(field(&document, "retrieval_evidence"), "source");
        assert_eq!(
            field(source, "reference_hex").text(),
            Some(hex(reference.as_bytes()).as_str())
        );
        assert_eq!(
            field(source, "commit").text(),
            Some(commit.to_string().as_str())
        );
        assert_eq!(
            field(&document, "publication_authorized"),
            &Value::Bool(false)
        );
        let Value::Array(sources) = field(&document, "untrusted_sources") else {
            panic!("agent context did not return source rows");
        };
        assert_eq!(sources.len(), if scoped { 2 } else { 4 });
    } else {
        assert_eq!(text(body, "ref_hex"), hex(reference.as_bytes()));
        assert_eq!(text(body, "source_commit"), commit.to_string());
        match std::str::from_utf8(reference.as_bytes()) {
            Ok(reference) => assert_eq!(text(body, "ref"), reference),
            Err(_) => assert!(body.contains("\"ref\":null"), "{body}"),
        }
        assert!(body.contains("\"transaction_created\":false"), "{body}");
        let (counter, expected) = match operation {
            "search-regex" => ("returned_matches", if scoped { 2 } else { 3 }),
            "search-symbols" | "search-symbols-index" => {
                ("returned_matches", if scoped { 1 } else { 2 })
            }
            "context-initial" => ("returned_files", if scoped { 2 } else { 4 }),
            _ => ("returned_hits", if scoped { 2 } else { 3 }),
        };
        if operation == "search-index" {
            let document = decode(body);
            assert_eq!(
                field(&document, "type").text(),
                Some("source_search_index_current")
            );
            assert!(
                field(&document, "index_number")
                    .text()
                    .unwrap()
                    .parse::<u64>()
                    .unwrap()
                    > 0
            );
            assert_eq!(field(&document, counter).unsigned(), Some(expected));
        } else {
            assert_eq!(number(body, counter), expected, "{operation}: {body}");
        }
    }
    assert!(body.contains(&hex(b"src/Thing.rs")), "{body}");
    if scoped {
        assert!(!body.contains(&hex(b"src2/Thing.rs")), "{body}");
        assert!(!body.contains(&hex(b"docs/Thing.txt")), "{body}");
    }
    assert!(!body.contains(&hex(b"src/main-only.rs")), "{body}");
}

fn successful(
    client: &Endpoint,
    operation: &str,
    form: &str,
    reference: &RefName,
    commit: GitOid,
    scoped: bool,
) {
    let reply = search(client, operation, form);
    status(&reply, 200);
    if operation == "search-progressive" {
        let records: Vec<_> = reply.body.lines().collect();
        assert_eq!(records.len(), 2, "{reply:?}");
        assert!(records[0].starts_with("{\"phase\":\"Initial\",\"answer\":{"));
        assert!(records[1].starts_with("{\"phase\":\"Refined\",\"answer\":{"));
        answer("search-initial", records[0], reference, commit, scoped);
        answer("context-initial", records[1], reference, commit, scoped);
    } else {
        answer(operation, &reply.body, reference, commit, scoped);
    }
}

#[test]
fn byte_exact_search_refs_keep_the_selected_commit_scope_and_authority() {
    for format in [GitHashAlgorithm::Sha1, GitHashAlgorithm::Sha256] {
        for (bytes, textual) in [
            (b"refs/heads/raw-\xff".as_slice(), None),
            (
                "refs/heads/non\u{a0}breaking".as_bytes(),
                Some("refs/heads/non%C2%A0breaking"),
            ),
        ] {
            let root = Scratch::new();
            let config = root.config(format);
            let (node, commit) = corpus(&root, format);
            let reference = RefName::try_new(bytes).unwrap();
            branch(&node, &reference, commit);
            // A parser that silently chooses main would return a different
            // commit and an extra matching file, even without snapshot pins.
            let main = edit(
                &node,
                commit,
                &[("src/main-only.rs", "pub fn ThingOnMain() {}\n")],
                b"advance-main-after-byte-ref",
            );
            assert_ne!(main, commit);
            index_reference(&node, &reference);
            let before = node
                .runtime()
                .block_on(node.materialize_admission_in(&node.request_context()))
                .unwrap();
            assert_eq!(before.snapshot().refs.get(&reference), Some(&commit));
            let credentials_path = root.0.join("credentials");
            credentials(&node, &credentials_path);
            let requests = SEARCHES.len() * if textual.is_some() { 5 } else { 4 };
            let server = Server::start(node, &credentials_path, requests, true, false);
            for (operation, query) in SEARCHES {
                let input = format!(
                    "object_format={}&ref_hex={}&{query}",
                    format.as_str(),
                    hex(bytes)
                );
                successful(&server.client, operation, &input, &reference, commit, false);
                successful(
                    &server.client,
                    operation,
                    &(input.clone() + "&path_prefix_hex=737263"),
                    &reference,
                    commit,
                    true,
                );
                if let Some(textual) = textual {
                    // Valid Git UTF-8 names include non-ASCII whitespace.
                    // Form text and exact-byte spelling select identical refs.
                    successful(
                        &server.client,
                        operation,
                        &format!("object_format={}&ref={textual}&{query}", format.as_str()),
                        &reference,
                        commit,
                        false,
                    );
                }
                for extra in [
                    format!("&ref={}", textual.unwrap_or("refs/heads/main")),
                    format!("&ref_hex={}", hex(bytes)),
                ] {
                    let refused = post(
                        &server.client,
                        operation,
                        'a',
                        &(input.clone() + &extra),
                        false,
                    );
                    status(&refused, 400);
                    for disclosure in ["\"source_commit\":", "untrusted_bytes_hex", "\"phase\":"] {
                        assert!(!refused.body.contains(disclosure), "{refused:?}");
                    }
                }
            }
            assert_eq!(server.finish().accepted_sessions(), requests);
            let node = reopen(&config);
            let after = node
                .runtime()
                .block_on(node.materialize_admission_in(&node.request_context()))
                .unwrap();
            assert_eq!(after.basis(), before.basis());
            assert_eq!(after.snapshot().refs, before.snapshot().refs);
            node.shutdown().unwrap();
        }
    }
}
