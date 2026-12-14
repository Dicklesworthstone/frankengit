#![forbid(unsafe_code)]
//! Real fg dispatch, stored hash-domain resolution and authority-bound JSON pages.

#[path = "../../fgit-node/tests/ref_history/support.rs"]
mod support;

use fgit_node::OneNode;
use fgit_node::ref_history::RefHistoryQuery;
use fgit_types::{GitHashAlgorithm, RootLayoutVersion};
use std::path::Path;
use std::process::{Command, Output};
use support::*;

fn run(storage: &Path, tenant: &str, repository: &str, options: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_fg"))
        .args(["--timeout-secs", "30", "reflog"])
        .arg(storage)
        .args([tenant, repository])
        .args(options)
        .output()
        .expect("the real fg binary starts")
}

fn success(output: Output) -> String {
    assert!(
        output.status.success(),
        "fg failed: status={:?}; stderr={}",
        output.status.code(),
        String::from_utf8_lossy(&output.stderr)
    );
    let text = String::from_utf8(output.stdout).unwrap();
    assert_eq!(
        text.lines().count(),
        1,
        "one complete JSON document is emitted"
    );
    assert!(text.starts_with("{\"type\":\"reference_history_page\",\"schema_version\":1,"));
    assert!(text.ends_with("\"node_closed\":true}\n"));
    text
}

// These two fields have restricted scalar alphabets: a canonical unsigned
// decimal decision and an algorithm-qualified lowercase-hex authority token.
// No general JSON parser or serialization dependency is needed to consume them.
fn next_decision(page: &str) -> u64 {
    let value = page.split_once("\"next_before_decision\":").unwrap().1;
    value.split_once(',').unwrap().0.parse().unwrap()
}

fn token(page: &str) -> &str {
    let value = page.split_once("\"snapshot_token\":\"").unwrap().1;
    value.split_once('"').unwrap().0
}

#[test]
fn real_reflog_binary_preserves_pages_in_both_hash_domains_and_refuses_stale_cursors() {
    for format in [GitHashAlgorithm::Sha1, GitHashAlgorithm::Sha256] {
        let scratch = Scratch::new();
        let (node, base, child, _) = fixture_with_layout(
            &scratch,
            format,
            RootLayoutVersion::AuthorityBoundObjectClosureMerkleV2,
        );
        accepted(apply(
            &node,
            &[create("refs/heads/topic", base)],
            "cli-create",
        ));
        accepted(apply(
            &node,
            &[update("refs/heads/topic", base, child)],
            "cli-advance",
        ));
        accepted(apply(
            &node,
            &[delete("refs/heads/topic", child)],
            "cli-delete",
        ));
        let expected = read(
            &node,
            &reference("refs/heads/topic"),
            RefHistoryQuery::default(),
        )
        .unwrap();
        assert_eq!(
            changes(&expected),
            vec![
                (Some(child), None),
                (Some(base), Some(child)),
                (None, Some(base)),
            ]
        );
        let storage = node.storage_root().to_path_buf();
        let tenant = node.tenant_id().to_string();
        let repository = node.repository_id().to_string();
        node.shutdown().unwrap();

        // Omit --object-format in both domains: the command must resolve the
        // stored incarnation instead of silently treating every repository as SHA-1.
        let first = success(run(
            &storage,
            &tenant,
            &repository,
            &[
                "--trusted-local",
                "--ref",
                "refs/heads/topic",
                "--limit",
                "2",
            ],
        ));
        assert!(first.contains(&format!("\"object_format\":\"{}\"", format.as_str())));
        assert!(first.contains(&format!("\"source_head\":\"{}\"", expected.source_head)));
        assert!(first.contains("\"reference_hex\":\"726566732f68656164732f746f706963\""));
        assert_eq!(first.matches("\"decision_sequence\":").count(), 2);
        assert!(first.contains(&format!("\"old\":\"{child}\",\"new\":null")));
        assert!(first.contains(&format!("\"old\":\"{base}\",\"new\":\"{child}\"")));
        assert!(first.contains("\"history_complete\":false"));
        assert_eq!(
            next_decision(&first),
            expected.entries[1].decision_sequence.get()
        );
        let before = next_decision(&first).to_string();
        let snapshot = token(&first).to_owned();

        let second = success(run(
            &storage,
            &tenant,
            &repository,
            &[
                "--trusted-local",
                "--ref",
                "refs/heads/topic",
                "--limit",
                "2",
                "--before-decision",
                &before,
                "--expected-head",
                &snapshot,
            ],
        ));
        assert_eq!(token(&second), snapshot);
        assert_eq!(second.matches("\"decision_sequence\":").count(), 1);
        assert!(second.contains(&format!("\"old\":null,\"new\":\"{base}\"")));
        assert!(second.contains("\"next_before_decision\":null,\"history_complete\":true"));

        let untrusted = run(
            &storage,
            &tenant,
            &repository,
            &["--ref", "refs/heads/topic"],
        );
        assert_eq!(untrusted.status.code(), Some(2));
        assert!(untrusted.stdout.is_empty());

        let mut node = OneNode::open_existing(scratch.config(format)).unwrap();
        node.bring_into_service_at_current_head().unwrap();
        accepted(apply(
            &node,
            &[create("refs/heads/unrelated", base)],
            "cli-invalidate-cursor",
        ));
        node.shutdown().unwrap();
        let stale = run(
            &storage,
            &tenant,
            &repository,
            &[
                "--trusted-local",
                "--ref",
                "refs/heads/topic",
                "--before-decision",
                &before,
                "--expected-head",
                &snapshot,
            ],
        );
        assert_eq!(stale.status.code(), Some(2));
        assert!(
            stale.stdout.is_empty(),
            "a rejected page must not emit a success prefix"
        );
        assert!(
            String::from_utf8(stale.stderr)
                .unwrap()
                .contains("ref_history_snapshot_changed")
        );
    }
}
