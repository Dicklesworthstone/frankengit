#![forbid(unsafe_code)]
//! Real authenticated HTTP -> native message search -> persisted authority.
#[path = "source_http/support.rs"]
mod support;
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
        credentials(&node, &credentials_path);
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
            "&message_contains=base&first_parent=true",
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
