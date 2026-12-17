#![forbid(unsafe_code)]
//! Path-bound recent history through the production authenticated listener.
#[path = "source_http/support.rs"]
pub mod support;
use support::*;

use fgit_forge::history::first_parent::path::FirstParentPathCursor;
use fgit_types::GitHashAlgorithm;

#[test]
fn native_path_cursor_pages_pin_bytes_ref_and_head_and_survive_reopen() {
    for format in [GitHashAlgorithm::Sha1, GitHashAlgorithm::Sha256] {
        let root = Scratch::new();
        let config = root.config(format);
        let (node, main) = fixture(&root, format);
        let before = generation(&node);
        let credentials_path = root.0.join("credentials");
        let _ = credentials(&node, &credentials_path);
        let server = Server::start(node, &credentials_path, 9, true, false);
        let query = format!(
            "{}&first_parent=true&path_hex={}&limit=1",
            common(format),
            hex(b"alpha.txt")
        );
        let first = post(&server.client, "log", 'a', &query, false);
        status(&first, 200);
        assert_eq!(text(&first.body, "type"), "source_first_parent_path_log");
        assert_eq!(text(&first.body, "profile"), "first-parent-path-prefix-v1");
        assert_eq!(
            text(&first.body, "path_selection"),
            "changed-against-first-parent-v1"
        );
        assert_eq!(text(&first.body, "source_commit"), main.to_string());
        assert_eq!(text(&first.body, "object_id"), main.to_string());
        assert_eq!(text(&first.body, "path_hex"), hex(b"alpha.txt"));
        assert_eq!(number(&first.body, "scanned_commits"), 1);
        assert_eq!(number(&first.body, "visited_commits"), 2);
        assert!(!first.body.contains("total_commits") && !first.body.contains("next_after"));
        let cursor = text(&first.body, "next_cursor");
        let decoded = FirstParentPathCursor::decode(cursor).unwrap();
        assert_eq!(decoded.path, b"alpha.txt");
        assert_eq!(decoded.tip, main);
        let tail_query = format!("{query}&cursor={cursor}");
        let tail = post(&server.client, "log", 'a', &tail_query, true);
        status(&tail, 200);
        assert_eq!(token(&tail), token(&first));
        assert!(tail.body.contains("\"commits\":[]"));
        assert!(tail.body.contains("\"root_reached\":true"));
        assert!(tail.body.contains("\"next_cursor\":null"));
        assert_eq!(number(&tail.body, "scanned_commits"), 1);
        assert_eq!(number(&tail.body, "visited_commits"), 2);
        for (suffix, code) in [("&max_commits=1", 413), ("&max_cached_bytes=1", 413)] {
            let refused = post(&server.client, "log", 'a', &(query.clone() + suffix), false);
            status(&refused, code);
            assert!(!refused.body.contains("body_hex"));
        }
        status(
            &post(
                &server.client,
                "log",
                'a',
                &tail_query.replacen(&hex(b"alpha.txt"), &hex(b"run"), 1),
                false,
            ),
            400,
        );
        status(
            &post(
                &server.client,
                "log",
                'a',
                &tail_query.replace("refs/heads/main", "refs/heads/other"),
                false,
            ),
            400,
        );
        status(&post(&server.client, "log", 'b', &query, false), 403);
        let missing = query.replace(&hex(b"alpha.txt"), &hex(b"never-present"));
        let empty = post(&server.client, "log", 'a', &missing, false);
        status(&empty, 200);
        assert!(
            empty.body.contains("\"commits\":[]") && empty.body.contains("\"root_reached\":true")
        );
        status(
            &post(
                &server.client,
                "log",
                'a',
                &(missing + "&max_commits=1"),
                false,
            ),
            413,
        );
        assert_eq!(server.finish().accepted_sessions(), 9);
        let node = reopen(&config);
        assert_eq!(generation(&node), before);
        let server = Server::start(node, &credentials_path, 2, true, false);
        assert_eq!(post(&server.client, "log", 'a', &query, true), first);
        assert_eq!(post(&server.client, "log", 'a', &tail_query, false), tail);
        assert_eq!(server.finish().accepted_sessions(), 2);
        let node = reopen(&config);
        assert_eq!(generation(&node), before);
        node.shutdown().unwrap();
    }
}
