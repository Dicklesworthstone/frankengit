//! Real authenticated TCP reads of the native ranked scorer and stored index.
use super::*;
use fgit_forge::source_search::SearchLimits;
use fgit_graph::lexical::{LexicalTokenProfile, RankedLexicalReport};
use fgit_node::source_retrieval::authorization::SourceReadContext;

fn ranked_form(format: GitHashAlgorithm) -> String {
    format!("{}&term_hex=6e6573746564&ranked=true", form(format))
}

fn hit_rows(body: &str) -> Vec<&str> {
    body.split_once("\"hits\":[")
        .unwrap()
        .1
        .split("\"document_id\":")
        .skip(1)
        .collect()
}

fn paths(body: &str) -> Vec<String> {
    hit_rows(body)
        .iter()
        .map(|hit| text(hit, "path_hex").to_owned())
        .collect()
}

fn assert_native_scores(body: &str, ranking: &RankedLexicalReport) {
    assert_eq!(number(body, "returned_hits"), ranking.scores.len() as u64);
    assert_eq!(
        number(body, "scoped_documents"),
        ranking.scoped_documents as u64
    );
    assert_eq!(
        number(body, "matched_documents"),
        ranking.matched_documents as u64
    );
    for ((row, hit), score) in hit_rows(body)
        .iter()
        .zip(&ranking.index.results.hits)
        .zip(&ranking.scores)
    {
        assert!(row.starts_with(&format!("\"{}\",", hit.document_id)));
        assert_eq!(text(row, "path_hex"), hex(&hit.path));
        assert_eq!(text(row, "blob"), hit.blob.to_string());
        assert_eq!(number(row, "matched_terms"), score.matched_terms as u64);
        assert_eq!(text(row, "rarity_q16"), score.rarity_q16.to_string());
        for span in &hit.spans {
            assert!(row.contains(&format!(
                "{{\"query_index\":{},\"byte_offset\":{},\"byte_length\":{}}}",
                span.query_index, span.byte_offset, span.byte_length,
            )));
        }
    }
}

#[test]
fn ranked_http_matches_native_any_term_scores_and_keeps_current_index_provenance() {
    for format in [GitHashAlgorithm::Sha1, GitHashAlgorithm::Sha256] {
        let root = Scratch::new();
        let config = root.config(format);
        let (node, commit) = fixture(&root, format);
        let before = generation(&node);
        let activation = build(&node, None);
        let reference = reference();
        let query = LexicalQuery::new(
            LexicalChannel::Content,
            &[b"needle".to_vec(), b"nested".to_vec()],
            &[],
        )
        .unwrap();
        let expected = node
            .runtime()
            .block_on(node.search_source_index_ranked_revalidated_local_in(
                &node.request_context(),
                RevalidatedIndexRequest::new(&reference, &query),
            ))
            .unwrap();
        let credentials_path = root.0.join("credentials");
        let _ = credentials(&node, &credentials_path);
        let server = Server::start(node, &credentials_path, 9, true, true);
        let input = ranked_form(format);
        let ordinary = post(
            &server.client,
            "search-index",
            'a',
            &input.replace("&ranked=true", ""),
            false,
        );
        status(&ordinary, 200);
        assert_eq!(number(&ordinary.body, "returned_hits"), 1);
        assert_eq!(text(&ordinary.body, "type"), "source_search_index_current");
        let disabled = post(
            &server.client,
            "search-index",
            'a',
            &input.replace("ranked=true", "ranked=false"),
            true,
        );
        status(&disabled, 200);
        assert_eq!(paths(&disabled.body), paths(&ordinary.body));
        assert!(!disabled.body.contains("matched_documents"));

        let all = post(&server.client, "search-index", 'a', &input, true);
        status(&all, 200);
        assert_eq!(text(&all.body, "type"), "source_search_index_ranked");
        assert_eq!(
            text(&all.body, "profile"),
            "source-lexical-coverage-rarity-v1"
        );
        assert_eq!(text(&all.body, "query_mode"), "any");
        assert_eq!(number(&all.body, "rarity_scale"), 65_536);
        assert!(all.body.contains("\"candidate_scan_complete\":true"));
        assert!(all.body.contains("\"term_document_frequencies\":[4,1]"));
        assert!(all.body.contains("\"complete\":true,\"next_after\":null"));
        assert_eq!(number(&all.body, "scoped_documents"), 5);
        assert_eq!(
            paths(&all.body),
            vec![
                hex(b"dir/nested.txt"),
                hex(b"alpha.txt"),
                hex(BINARY_PATH),
                hex(b"run"),
            ]
        );
        assert_native_scores(&all.body, expected.ranking());

        let top = post(
            &server.client,
            "search-index",
            'a',
            &(input.clone() + "&limit=1"),
            false,
        );
        status(&top, 200);
        assert_eq!(paths(&top.body), vec![hex(b"dir/nested.txt")]);
        assert_eq!(number(&top.body, "matched_documents"), 4);
        assert_eq!(number(&top.body, "scoped_documents"), 5);
        assert!(top.body.contains("\"term_document_frequencies\":[4,1]"));
        assert!(top.body.contains("\"complete\":false,\"next_after\":null"));

        let scoped = post(
            &server.client,
            "search-index",
            'a',
            &(input.clone() + "&path_prefix_hex=646972"),
            false,
        );
        status(&scoped, 200);
        assert_eq!(number(&scoped.body, "scoped_documents"), 1);
        assert!(scoped.body.contains("\"term_document_frequencies\":[1,1]"));
        assert_eq!(text(hit_rows(&scoped.body)[0], "rarity_q16"), "131072");
        let names = post(
            &server.client,
            "search-index",
            'a',
            &(input.clone() + "&channel=path"),
            false,
        );
        status(&names, 200);
        assert_eq!(paths(&names.body), vec![hex(b"dir/nested.txt")]);
        assert!(names.body.contains("\"spans\":[{\"query_index\":1,"));
        assert!(names.body.contains("\"term_document_frequencies\":[0,1]"));

        status(&issue(&server.client, 1), 200);
        let pinned = format!(
            "{input}&expected_head={}&expected_commit={commit}&index_token={}&index_number={}",
            token(&all),
            index_token(&activation),
            activation.authority_generation.get(),
        );
        let stale = post(&server.client, "search-index", 'a', &pinned, false);
        status(&stale, 409);
        assert!(!stale.body.contains("matched_documents"));
        let reused = post(&server.client, "search-index", 'a', &input, false);
        status(&reused, 200);
        assert_native_scores(&reused.body, expected.ranking());
        assert!(reused.body.contains("\"distinct_provenance\":true"));
        assert_eq!(text(&reused.body, "index_token"), index_token(&activation));
        assert_eq!(
            text(nested(&reused.body, "indexed_source"), "snapshot_token"),
            token(&all)
        );
        assert_ne!(token(&reused), token(&all));
        assert_eq!(server.finish().accepted_sessions(), 9);
        let node = reopen(&config);
        assert_eq!(generation(&node), before + 1);
        node.shutdown().unwrap();
    }
}

fn assert_no_search_disclosure(reply: &Reply) {
    for field in [
        "hits",
        "indexed_source",
        "omissions",
        "matched_documents",
        "scoped_documents",
        "term_document_frequencies",
    ] {
        assert!(
            !reply.body.contains(&format!("\"{field}\"")),
            "{}",
            reply.raw
        );
    }
}

#[test]
fn ranked_http_keeps_source_grants_live_and_refuses_cursors_exact_mode_and_exhaustion() {
    for format in [GitHashAlgorithm::Sha1, GitHashAlgorithm::Sha256] {
        let root = Scratch::new();
        let config = root.config(format);
        let (node, commit) = fixture(&root, format);
        let before = generation(&node);
        let activation = build(&node, None);
        let path = root.0.join("credentials");
        let header = credentials(&node, &path);
        let server = Server::start(node, &path, 11, true, true);
        let input = ranked_form(format);
        let allowed = post(&server.client, "search-index", 'a', &input, false);
        status(&allowed, 200);
        for (credential, expected) in [('b', 403), ('c', 403), ('d', 401)] {
            let denied = post(&server.client, "search-index", credential, &input, false);
            status(&denied, expected);
            assert_no_search_disclosure(&denied);
        }
        let pinned_cursor = format!(
            "{input}&after=1&expected_head={}&expected_commit={commit}&index_token={}&index_number={}",
            token(&allowed),
            index_token(&activation),
            activation.authority_generation.get(),
        );
        for (request, code) in [
            (
                input.clone() + "&source_mode=exact",
                "unsupported_ranked_source_mode",
            ),
            (pinned_cursor, "unsupported_ranked_continuation"),
        ] {
            let refused = post(&server.client, "search-index", 'a', &request, true);
            status(&refused, 400);
            assert!(refused.body.contains(code));
            assert_no_search_disclosure(&refused);
        }
        for suffix in ["&max_work=1", "&max_payload_bytes=1"] {
            let refused = post(
                &server.client,
                "search-index",
                'a',
                &(input.clone() + suffix),
                false,
            );
            status(&refused, 413);
            assert_no_search_disclosure(&refused);
        }
        let keyed = exchange(
            &server.client,
            &request(
                &server.client,
                "/api/v1/source/search-index",
                'a',
                &format!(
                    "Content-Type: application/x-www-form-urlencoded\r\nContent-Length: {}\r\nIdempotency-Key: ranked-is-a-read\r\n",
                    input.len(),
                ),
                input.as_bytes(),
            ),
            true,
        );
        status(&keyed, 400);
        assert_no_search_disclosure(&keyed);
        replace(&path, &(header + &row('e', OWNER, "read")));
        let revoked = post(&server.client, "search-index", 'a', &input, false);
        status(&revoked, 401);
        assert_no_search_disclosure(&revoked);
        status(
            &post(&server.client, "search-index", 'e', &input, true),
            200,
        );
        assert_eq!(server.finish().accepted_sessions(), 11);
        let node = reopen(&config);
        assert_eq!(generation(&node), before);
        node.shutdown().unwrap();
    }
}

#[test]
fn ranked_partial_indexes_keep_omissions_separate_from_result_completeness() {
    for format in [GitHashAlgorithm::Sha1, GitHashAlgorithm::Sha256] {
        for profile in [
            LexicalTokenProfile::AsciiWordV1,
            LexicalTokenProfile::UnicodeWordV1,
        ] {
            let root = Scratch::new();
            let config = root.config(format);
            let (node, _) = fixture(&root, format);
            node.runtime()
                .block_on(node.build_source_index_with_profile_local_in(
                    &node.outbox_delivery_context(),
                    &reference(),
                    None,
                    None,
                    None,
                    SearchLimits {
                        max_file_bytes: TEXT.len() - 1,
                        ..Default::default()
                    },
                    profile,
                ))
                .unwrap();
            let path = root.0.join("credentials");
            let _ = credentials(&node, &path);
            let server = Server::start(node, &path, 3, true, false);
            let input = format!("{}&token_profile={}", ranked_form(format), profile.as_str());
            let all = post(&server.client, "search-index", 'a', &input, false);
            status(&all, 200);
            assert_eq!(number(&all.body, "returned_hits"), 3);
            assert_eq!(number(&all.body, "scoped_documents"), 4);
            assert_eq!(number(&all.body, "omitted_files"), 1);
            assert_eq!(text(&all.body, "index_profile"), profile.omission_profile());
            assert!(all.body.contains("\"coverage_complete\":false"));
            assert!(all.body.contains("\"complete\":true,\"next_after\":null"));
            let top = post(
                &server.client,
                "search-index",
                'a',
                &(input + "&limit=1"),
                true,
            );
            status(&top, 200);
            assert!(top.body.contains("\"complete\":false,\"next_after\":null"));
            let absent = post(
                &server.client,
                "search-index",
                'a',
                &format!(
                    "{}&term_hex=616273656e74&ranked=true&token_profile={}",
                    common(format),
                    profile.as_str()
                ),
                false,
            );
            status(&absent, 200);
            assert_eq!(number(&absent.body, "matched_documents"), 0);
            assert!(absent.body.contains("\"hits\":[]"));
            for reply in [&top, &absent] {
                assert_eq!(
                    reply.body.split_once("\"omissions\":").unwrap().1,
                    all.body.split_once("\"omissions\":").unwrap().1
                );
            }
            assert_eq!(server.finish().accepted_sessions(), 3);
            let node = reopen(&config);
            let read = SourceReadContext::trusted_local_native(&node);
            let fields = vec![
                ("ref".into(), "refs/heads/main".into()),
                ("term_hex".into(), "6e6565646c65".into()),
                ("ranked".into(), "true".into()),
                ("token_profile".into(), profile.as_str().into()),
            ];
            let complete =
                fgit_node::source_index_json(&node, &read, fields.clone(), 1024 * 1024).unwrap();
            assert_eq!(text(&complete, "type"), "source_search_index_ranked");
            assert!(fgit_node::source_index_json(&node, &read, fields, 128).is_err());
            node.shutdown().unwrap();
        }
    }
}

#[test]
fn ranked_unicode_spans_use_the_original_bytes_and_missing_indexes_do_not_scan() {
    for format in [GitHashAlgorithm::Sha1, GitHashAlgorithm::Sha256] {
        let root = Scratch::new();
        let config = root.config(format);
        let (node, _) = fixture_with_text(
            &root,
            format,
            config.clone(),
            "Needle needle İstanbul 東京\n".as_bytes(),
        );
        let path = root.0.join("credentials");
        let _ = credentials(&node, &path);
        let server = Server::start(node, &path, 1, true, false);
        let input = format!(
            "{}&term_hex={}&ranked=true&token_profile=unicode-word-postings-v1",
            form(format),
            hex("İSTANBUL".as_bytes())
        );
        let missing = post(&server.client, "search-index", 'a', &input, false);
        status(&missing, 409);
        assert!(missing.body.contains("source_index_uninitialized"));
        assert_no_search_disclosure(&missing);
        assert_eq!(server.finish().accepted_sessions(), 1);
        let node = reopen(&config);
        node.runtime()
            .block_on(node.build_source_index_with_profile_local_in(
                &node.request_context(),
                &reference(),
                None,
                None,
                None,
                Default::default(),
                LexicalTokenProfile::UnicodeWordV1,
            ))
            .unwrap();
        let _ = credentials(&node, &path);
        let server = Server::start(node, &path, 1, true, false);
        let found = post(&server.client, "search-index", 'a', &input, true);
        status(&found, 200);
        assert_eq!(number(&found.body, "schema_version"), 3);
        assert_eq!(paths(&found.body)[0], hex(b"alpha.txt"));
        assert!(
            found
                .body
                .contains("\"query_index\":0,\"byte_offset\":14,\"byte_length\":9")
        );
        assert!(found.body.contains(&hex("i\u{307}stanbul".as_bytes())));
        assert_eq!(server.finish().accepted_sessions(), 1);
        let node = reopen(&config);
        let _ = credentials(&node, &path);
        let server = Server::start(node, &path, 1, false, false);
        let disabled = post(&server.client, "search-index", 'a', &input, false);
        status(&disabled, 403);
        assert_no_search_disclosure(&disabled);
        assert_eq!(server.finish().accepted_sessions(), 1);
    }
}
