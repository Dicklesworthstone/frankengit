//! Real MCP ranked reads over persisted native indexes in both Git domains.
use super::*;

fn ranked_query(channel: &str) -> Object {
    let mut args = query(channel);
    args.insert("ranked".into(), Value::Bool(true));
    args.insert(
        "terms_hex".into(),
        Value::Array(vec![
            text(hex(b"Needle")),
            text(hex(if channel == "content" {
                b"unrelated"
            } else {
                b"Other"
            })),
        ]),
    );
    args
}

fn retain_pins(args: &mut Object, page: &Object) {
    for (input, output) in [
        ("expected_head", "snapshot_token"),
        ("expected_commit", "source_commit"),
        ("index_token", "index_token"),
        ("index_number", "index_number"),
    ] {
        args.insert(input.into(), page[output].clone());
    }
}

#[test]
fn persisted_ranked_mcp_returns_any_term_top_k_and_repeats_exact_pins_without_a_cursor() {
    for format in [GitHashAlgorithm::Sha1, GitHashAlgorithm::Sha256] {
        let (_scratch, mut backend, commit) = seeded(format, true);
        let before = head_bytes(&backend);
        for channel in ["content", "path"] {
            let args = ranked_query(channel);
            let top = protocol_call(&mut backend, args.clone());
            let top = top.object().unwrap();
            assert_eq!(top["type"].text(), Some("source_search_index_ranked"));
            assert_eq!(
                top["profile"].text(),
                Some("source-lexical-coverage-rarity-v1")
            );
            assert_eq!(
                top["source_commit"].text(),
                Some(commit.to_string().as_str())
            );
            assert_eq!(top["query_mode"].text(), Some("any"));
            assert_eq!(top["candidate_scan_complete"], Value::Bool(true));
            assert_eq!(top["scoped_documents"].text(), Some("6"));
            assert_eq!(
                top["matched_documents"].text(),
                Some(if channel == "content" { "6" } else { "5" })
            );
            assert_eq!(
                top["term_document_frequencies"],
                Value::Array(vec![
                    text("4"),
                    text(if channel == "content" { "2" } else { "1" })
                ])
            );
            assert_eq!(top["complete"], Value::Bool(false));
            assert_eq!(top["next_after"], Value::Null);
            assert_eq!(top["coverage_complete"], Value::Bool(true));
            let hits = rows(&top["hits"]);
            assert_eq!(hits.len(), 2);
            assert_eq!(
                hits[0].object().unwrap()["path_hex"].text(),
                Some(
                    hex(if channel == "content" {
                        b"README"
                    } else {
                        b"src/Other.rs"
                    })
                    .as_str()
                )
            );
            assert_eq!(
                hits[0].object().unwrap()["rarity_q16"].text(),
                Some(if channel == "content" {
                    "152917"
                } else {
                    "229376"
                })
            );
            assert_eq!(hits[0].object().unwrap()["matched_terms"].text(), Some("1"));
            assert_eq!(
                rows(&hits[0].object().unwrap()["spans"])[0]
                    .object()
                    .unwrap()["query_index"]
                    .text(),
                Some("1")
            );

            let mut all = args.clone();
            retain_pins(&mut all, top);
            all.insert("limit".into(), json::number(100));
            let complete = backend.call(NAME, &all).unwrap();
            let complete = complete.object().unwrap();
            assert_eq!(complete["complete"], Value::Bool(true));
            assert_eq!(complete["next_after"], Value::Null);
            assert_eq!(complete["returned_hits"], top["matched_documents"]);
            for name in [
                "snapshot_token",
                "source_commit",
                "index_token",
                "index_number",
                "term_document_frequencies",
            ] {
                assert_eq!(complete[name], top[name], "{channel} {name}");
            }
            all.insert("after".into(), text("1"));
            assert_eq!(
                backend.call(NAME, &all).unwrap_err().code,
                "unsupported_ranked_continuation"
            );

            let mut ordinary = args.clone();
            ordinary.insert("ranked".into(), Value::Bool(false));
            let ordinary = backend.call(NAME, &ordinary).unwrap();
            let ordinary = ordinary.object().unwrap();
            assert_eq!(ordinary["type"].text(), Some("source_search_index_current"));
            assert_eq!(ordinary["returned_hits"].text(), Some("0"));
            assert!(!ordinary.contains_key("matched_documents"));

            let mut scoped = args.clone();
            scoped.insert(
                "path_prefixes_hex".into(),
                Value::Array(vec![text(hex(b"src"))]),
            );
            scoped.insert("limit".into(), json::number(100));
            let scoped = backend.call(NAME, &scoped).unwrap();
            let scoped = scoped.object().unwrap();
            assert_eq!(scoped["scoped_documents"].text(), Some("4"));
            assert_eq!(scoped["matched_documents"].text(), Some("4"));
            assert_eq!(
                scoped["term_document_frequencies"],
                Value::Array(vec![text("3"), text("1")])
            );
            assert_eq!(
                rows(&scoped["hits"])[0].object().unwrap()["path_hex"].text(),
                Some(hex(b"src/Other.rs").as_str())
            );
            for name in ["max_work", "max_payload_bytes"] {
                let mut narrow = args.clone();
                narrow.insert(name.into(), json::number(1));
                assert!(!backend.call(NAME, &narrow).unwrap_err().invalid);
            }
        }
        assert_eq!(head_bytes(&backend), before);
        backend.close().unwrap();
    }
}

#[test]
fn persisted_ranked_unicode_uses_normalized_term_indices_and_original_byte_spans() {
    for format in [GitHashAlgorithm::Sha1, GitHashAlgorithm::Sha256] {
        let (_scratch, mut backend, _) =
            seeded_with_profile(format, true, LexicalTokenProfile::UnicodeWordV1);
        let before = head_bytes(&backend);
        for channel in ["content", "path"] {
            let mut args = query(channel);
            args.insert("ranked".into(), Value::Bool(true));
            args.insert("token_profile".into(), text("unicode-word-postings-v1"));
            args.insert(
                "terms_hex".into(),
                Value::Array(vec![text(hex(b"absent")), text(hex("İSTANBUL".as_bytes()))]),
            );
            let result = protocol_call(&mut backend, args);
            let result = result.object().unwrap();
            assert_eq!(result["schema_version"], json::number(3));
            assert_eq!(
                result["terms_hex"],
                Value::Array(vec![
                    text(hex(b"absent")),
                    text(hex("i\u{307}stanbul".as_bytes()))
                ])
            );
            assert_eq!(
                result["term_document_frequencies"],
                Value::Array(vec![text("0"), text("1")])
            );
            assert_eq!(result["matched_documents"].text(), Some("1"));
            let hit = rows(&result["hits"])[0].object().unwrap();
            assert_eq!(hit["rarity_q16"].text(), Some("262144"));
            let span = rows(&hit["spans"])[0].object().unwrap();
            assert_eq!(span["query_index"].text(), Some("1"));
            assert_eq!(
                span["byte_offset"].text(),
                Some(if channel == "content" { "0" } else { "4" })
            );
            assert_eq!(span["byte_length"].text(), Some("9"));
        }
        assert_eq!(head_bytes(&backend), before);
        backend.close().unwrap();
    }
}

#[test]
fn ranked_repeat_requires_original_source_pins_while_new_read_retains_index_provenance() {
    for format in [GitHashAlgorithm::Sha1, GitHashAlgorithm::Sha256] {
        let (_scratch, mut backend, commit) = seeded(format, true);
        let args = ranked_query("content");
        let first = backend.call(NAME, &args).unwrap();
        let first = first.object().unwrap();
        let mut repeat = args.clone();
        retain_pins(&mut repeat, first);
        let request = backend.node.request_context();
        let changed = backend
            .node
            .runtime()
            .block_on(backend.node.admit_branch_updates_durable_in(
                &request,
                &session(b"ranked-advance-other-ref"),
                &[RefCommand {
                    name: RefName::try_new(b"refs/heads/unrelated").unwrap(),
                    expected_old: ExpectedOld::Absent,
                    proposed_new: ProposedNew::Update(commit),
                    force: false,
                }],
                Default::default(),
            ))
            .unwrap();
        assert!(matches!(
            changed.commands[0].terminal.outcome,
            DecisionOutcome::Committed { .. }
        ));
        let changed_head = head_bytes(&backend);
        assert_eq!(
            backend.call(NAME, &repeat).unwrap_err().code,
            "source_snapshot_moved"
        );
        let current = backend.call(NAME, &args).unwrap();
        let current = current.object().unwrap();
        assert_ne!(current["snapshot_token"], first["snapshot_token"]);
        assert_eq!(current["source_commit"], first["source_commit"]);
        assert_eq!(current["index_token"], first["index_token"]);
        assert_eq!(current["index_number"], first["index_number"]);
        assert_eq!(current["distinct_provenance"], Value::Bool(true));
        assert_eq!(
            current["indexed_source"].object().unwrap()["snapshot_token"],
            first["snapshot_token"]
        );
        assert_eq!(head_bytes(&backend), changed_head);
        backend.close().unwrap();
    }
}
