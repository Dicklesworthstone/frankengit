#![forbid(unsafe_code)]
//! Real authenticated HTTP -> native message search -> persisted authority.
#[path = "source_http/support.rs"]
pub mod support;
use fgit_forge::history::LogOptions;
use fgit_types::{GitHashAlgorithm, RefName};
use support::*;

#[test]
fn literal_message_pages_filter_before_pagination_and_never_publish() {
    for format in [GitHashAlgorithm::Sha1, GitHashAlgorithm::Sha256] {
        let root = Scratch::new();
        let config = root.config(format);
        let (node, main) = fixture(&root, format);
        let before = generation(&node);
        let (_, all) = node
            .runtime()
            .block_on(node.read_commit_history_in(
                &node.request_context(),
                &RefName::try_new(b"refs/heads/main").unwrap(),
                &Default::default(),
                None,
                LogOptions::default(),
            ))
            .unwrap();
        let base = &all.commits[1];
        let credentials_path = root.0.join("credentials");
        let _ = credentials(&node, &credentials_path);
        let server = Server::start(node, &credentials_path, 16, true, false);
        let query = common(format);
        let filtered = post(
            &server.client,
            "log",
            'a',
            &(query.clone() + "&message_contains=base&limit=1"),
            false,
        );
        status(&filtered, 200);
        assert_eq!(text(&filtered.body, "type"), "source_log");
        assert_eq!(text(&filtered.body, "source_commit"), main.to_string());
        assert_eq!(text(&filtered.body, "object_id"), base.id.to_string());
        assert_eq!(text(&filtered.body, "body_hex"), hex(&base.body));
        assert_eq!(text(&filtered.body, "message_contains_hex"), hex(b"base"));
        assert_eq!(
            text(&filtered.body, "message_selection"),
            "byte-exact-contains-v1"
        );
        assert_eq!(
            text(&filtered.body, "total_commits_scope"),
            "matching-message"
        );
        assert_eq!(number(&filtered.body, "total_commits"), 1);
        assert!(filtered.body.contains("\"history_simplified\":false"));
        assert!(
            filtered
                .body
                .contains("\"transaction_created\":false,\"published\":false")
        );
        assert_eq!(
            post(
                &server.client,
                "log",
                'a',
                &(query.clone() + "&message_contains_hex=62617365&limit=1"),
                true
            ),
            filtered
        );
        let first = post(
            &server.client,
            "log",
            'a',
            &(query.clone() + "&message_contains=b&limit=1"),
            false,
        );
        status(&first, 200);
        assert_eq!(number(&first.body, "total_commits"), 2);
        assert_eq!(number(&first.body, "next_after"), 1);
        let pin = token(&first);
        let tail = post(
            &server.client,
            "log",
            'a',
            &format!("{query}&message_contains=b&limit=1&after=1&expected_head={pin}"),
            true,
        );
        status(&tail, 200);
        assert_eq!(text(&tail.body, "object_id"), base.id.to_string());
        assert_eq!(token(&tail), pin);
        assert!(tail.body.contains("\"next_after\":null"));
        let end = post(
            &server.client,
            "log",
            'a',
            &format!("{query}&message_contains=b&after=2&expected_head={pin}"),
            false,
        );
        status(&end, 200);
        assert!(end.body.contains("\"commits\":[]"));
        status(
            &post(
                &server.client,
                "log",
                'a',
                &format!("{query}&message_contains=b&after=3&expected_head={pin}"),
                false,
            ),
            400,
        );
        status(
            &post(
                &server.client,
                "log",
                'a',
                &(query.clone() + "&message_contains=b&after=1"),
                false,
            ),
            400,
        );
        let no_match = post(
            &server.client,
            "log",
            'a',
            &(query.clone() + "&message_contains=Fixture"),
            false,
        );
        status(&no_match, 200);
        assert_eq!(
            number(&no_match.body, "total_commits"),
            0,
            "author headers are excluded; case is exact"
        );
        assert!(no_match.body.contains("\"commits\":[]"));
        for suffix in [
            "&message_contains=absent&max_commits=1",
            "&message_contains=absent&max_metadata_bytes=1",
        ] {
            let refused = post(&server.client, "log", 'a', &(query.clone() + suffix), false);
            status(&refused, 413);
            assert!(!refused.body.contains("\"commits\":[]"));
        }
        status(
            &post(
                &server.client,
                "log",
                'a',
                &format!(
                    "{query}&message_contains=base&expected_head=alg:1:{}",
                    "ab".repeat(32)
                ),
                false,
            ),
            409,
        );
        status(
            &post(
                &server.client,
                "log",
                'a',
                &format!("{query}&message_contains=base&expected_commit={}", base.id),
                false,
            ),
            409,
        );
        for suffix in [
            "&message_contains=base&path_hex=61",
            "&message_contains=base&first_parent=true&path_hex=61",
        ] {
            status(
                &post(&server.client, "log", 'a', &(query.clone() + suffix), false),
                400,
            );
        }
        status(
            &post(
                &server.client,
                "blame",
                'a',
                &(query.clone() + "&message_contains=base&path_hex=616c7068612e747874"),
                false,
            ),
            400,
        );
        status(
            &post(
                &server.client,
                "log",
                'b',
                &(query + "&message_contains=base"),
                false,
            ),
            403,
        );
        assert_eq!(server.finish().accepted_sessions(), 16);
        let node = reopen(&config);
        assert_eq!(generation(&node), before);
        node.shutdown().unwrap();
    }
}

#[test]
fn sparse_first_parent_search_reports_work_and_resumes_from_the_same_literal_and_snapshot() {
    for format in [GitHashAlgorithm::Sha1, GitHashAlgorithm::Sha256] {
        let root = Scratch::new();
        let config = root.config(format);
        let (node, main) = fixture(&root, format);
        let before = generation(&node);
        let (_, all) = node
            .runtime()
            .block_on(node.read_commit_history_in(
                &node.request_context(),
                &RefName::try_new(b"refs/heads/main").unwrap(),
                &Default::default(),
                None,
                LogOptions::default(),
            ))
            .unwrap();
        let (tip, base) = (&all.commits[0], &all.commits[1]);
        let credentials_path = root.0.join("credentials");
        let _ = credentials(&node, &credentials_path);
        let server = Server::start(node, &credentials_path, 9, true, false);
        let query = common(format) + "&first_parent=true&scan_limit=1&limit=1";
        let first = post(
            &server.client,
            "log",
            'a',
            &format!("{query}&message_contains=base"),
            false,
        );
        status(&first, 200);
        assert_eq!(text(&first.body, "type"), "source_first_parent_message_log");
        assert_eq!(
            text(&first.body, "profile"),
            "first-parent-message-prefix-v1"
        );
        assert_eq!(text(&first.body, "scope"), "first_parent_matching_message");
        assert_eq!(text(&first.body, "ordering"), "stored-first-parent-v1");
        assert_eq!(
            text(&first.body, "message_selection"),
            "byte-exact-contains-v1"
        );
        assert_eq!(text(&first.body, "message_contains_hex"), hex(b"base"));
        assert_eq!(text(&first.body, "source_commit"), main.to_string());
        assert_eq!(text(&first.body, "stop_reason"), "scan_limit");
        assert_eq!(number(&first.body, "after"), 0);
        assert_eq!(number(&first.body, "scanned_commits"), 1);
        assert_eq!(number(&first.body, "visited_commits"), 1);
        assert_eq!(number(&first.body, "metadata_bytes"), tip.body.len() as u64);
        assert!(first.body.contains("\"root_reached\":false"));
        assert!(first.body.contains("\"commits\":[]"));
        assert!(!first.body.contains("total_commits") && !first.body.contains("next_after"));
        let cursor = text(&first.body, "next_cursor");
        let tail = post(
            &server.client,
            "log",
            'a',
            &format!("{query}&message_contains_hex=62617365&cursor={cursor}"),
            true,
        );
        status(&tail, 200);
        assert_eq!(token(&tail), token(&first));
        assert_eq!(text(&tail.body, "source_commit"), main.to_string());
        assert_eq!(text(&tail.body, "object_id"), base.id.to_string());
        assert_eq!(text(&tail.body, "body_hex"), hex(&base.body));
        assert_eq!(text(&tail.body, "stop_reason"), "root_reached");
        assert_eq!(number(&tail.body, "after"), 1);
        assert_eq!(number(&tail.body, "scanned_commits"), 1);
        assert_eq!(number(&tail.body, "visited_commits"), 2);
        assert_eq!(
            number(&tail.body, "metadata_bytes"),
            (tip.body.len() + base.body.len()) as u64
        );
        assert!(tail.body.contains("\"root_reached\":true"));
        assert!(tail.body.contains("\"next_cursor\":null"));
        assert!(
            tail.body
                .contains("\"transaction_created\":false,\"published\":false")
        );

        for suffix in [
            format!("&message_contains=Base&cursor={cursor}"),
            format!(
                "&message_contains=base&cursor={cursor}&expected_commit={}",
                base.id
            ),
        ] {
            let refused = post(
                &server.client,
                "log",
                'a',
                &(query.clone() + &suffix),
                false,
            );
            status(&refused, 400);
            assert!(!refused.body.contains("body_hex"));
        }
        let budget = post(
            &server.client,
            "log",
            'a',
            &format!("{query}&message_contains_hex=ff&max_commits=1"),
            false,
        );
        status(&budget, 200);
        assert_eq!(text(&budget.body, "stop_reason"), "commit_limit");
        assert!(budget.body.contains("\"commits\":[]"));
        let both = post(
            &server.client,
            "log",
            'a',
            &format!("{query}&message_contains=b"),
            false,
        );
        status(&both, 200);
        assert_eq!(text(&both.body, "stop_reason"), "match_limit");
        assert_eq!(text(&both.body, "object_id"), main.to_string());
        let bounded = post(
            &server.client,
            "log",
            'a',
            &format!("{query}&message_contains=base&max_metadata_bytes=1"),
            false,
        );
        status(&bounded, 413);
        assert!(!bounded.body.contains("\"commits\":[]"));
        let denied = post(
            &server.client,
            "log",
            'b',
            &format!("{query}&message_contains=base"),
            false,
        );
        status(&denied, 403);
        let stale = post(
            &server.client,
            "log",
            'a',
            &format!(
                "{query}&message_contains=base&expected_head=alg:1:{}",
                "ab".repeat(32)
            ),
            false,
        );
        status(&stale, 409);
        assert_eq!(server.finish().accepted_sessions(), 9);
        let node = reopen(&config);
        assert_eq!(generation(&node), before);
        node.shutdown().unwrap();
    }
}
