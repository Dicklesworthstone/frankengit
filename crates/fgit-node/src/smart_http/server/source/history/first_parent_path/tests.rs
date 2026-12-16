use super::super::{GitObjectKind, GitOid, HistoryCommit, MAX_REPLY_BYTES, git_object_id};
use super::*;
use fgit_types::{CANONICAL_CODEC_VERSION, DigestAlgorithmId, DigestBytes};

fn form(format: GitHashAlgorithm) -> String {
    format!(
        "object_format={}&ref=refs/heads/main&first_parent=true&path_hex=61ff",
        format.as_str()
    )
}

fn head() -> RepositoryAuthorityHeadId {
    RepositoryAuthorityHeadId::from_digest(
        DigestAlgorithmId::try_new(1).unwrap(),
        CANONICAL_CODEC_VERSION,
        DigestBytes::try_new(&[0x31; 32]).unwrap(),
    )
}

fn record(format: GitHashAlgorithm, parents: Vec<GitOid>, message: &str) -> HistoryCommit {
    let tree = git_object_id(format, GitObjectKind::Tree, &[]);
    let mut body = format!("tree {tree}\n");
    for parent in &parents {
        let _ = std::fmt::Write::write_fmt(&mut body, format_args!("parent {parent}\n"));
    }
    body.push_str("author Test <test@example.invalid> 1 +0000\ncommitter Test <test@example.invalid> 1 +0000\n\n");
    body.push_str(message);
    let body = body.into_bytes();
    HistoryCommit {
        id: git_object_id(format, GitObjectKind::Commit, &body),
        tree,
        parents,
        body,
    }
}

fn sample(format: GitHashAlgorithm) -> (Command, FirstParentPathPage) {
    let root = record(format, vec![], "root");
    let middle = record(format, vec![root.id], "middle");
    let tip = record(format, vec![middle.id], "unchanged tip");
    let query = Command::parse(format!("{}&limit=1", form(format)).as_bytes(), format).unwrap();
    let page = FirstParentPathPage {
        tip: tip.id,
        path: vec![b'a', 0xff],
        after: 0,
        next_after: Some(2),
        root_reached: false,
        scanned_commits: 2,
        visited_commits: 3,
        visited_parent_edges: 2,
        metadata_bytes: root.body.len() + middle.body.len() + tip.body.len(),
        tree_entries: 2,
        cached_bytes: 1024,
        commits: vec![middle],
    };
    (query, page)
}

#[test]
fn path_profile_binds_selection_and_accepts_independent_tree_budgets() {
    for format in [GitHashAlgorithm::Sha1, GitHashAlgorithm::Sha256] {
        let (query, page) = sample(format);
        assert!(query.first_parent.is_none() && query.path.is_none());
        let options = query.first_parent_path.as_ref().unwrap();
        assert_eq!(options.path, [b'a', 0xff]);
        assert!(validate_page(&query.selection, options, head(), &page, format).is_ok());
        let cursor = page
            .continuation(head(), &query.selection.reference)
            .unwrap();
        let token = cursor.encode();
        let bytes = format!(
            "{}&cursor={token}&limit=2&max_commits=8&max_edges=9&max_tree_entries=10&max_cached_bytes=1024&max_metadata_bytes=2048",
            form(format)
        );
        let parsed = Command::parse(bytes.as_bytes(), format).unwrap();
        let options = parsed.first_parent_path.unwrap();
        assert_eq!(options.cursor, Some(cursor));
        assert_eq!(options.log_options().after, 2);
        assert_eq!(options.limits.max_tree_entries, 10);
        assert_eq!(options.limits.max_cached_bytes, 1024);
        assert_eq!(options.limits.max_metadata_bytes, 2048);
        for invalid in [
            bytes.replace("path_hex=61ff", "path_hex=61fe"),
            bytes.replace("refs/heads/main", "refs/heads/other"),
            bytes.replace("first_parent=true", "first_parent=false"),
            bytes.replace("&path_hex=61ff", ""),
            format!("{bytes}&after=0"),
            format!("{bytes}&message_contains=needle"),
            format!(
                "{bytes}&expected_commit={}",
                "ab".repeat(format.digest_len())
            ),
            format!("{bytes}&expected_head=alg:1:{}", "32".repeat(32)),
            bytes.replace("max_tree_entries=10", "max_tree_entries=100001"),
        ] {
            assert!(
                Command::parse(invalid.as_bytes(), format).is_err(),
                "{invalid}"
            );
        }
    }
}

#[test]
fn matched_rows_are_not_mistaken_for_scanned_commits_and_forged_counters_refuse() {
    for format in [GitHashAlgorithm::Sha1, GitHashAlgorithm::Sha256] {
        let (query, page) = sample(format);
        let options = query.first_parent_path.as_ref().unwrap();
        let valid = |page: &FirstParentPathPage| {
            validate_page(&query.selection, options, head(), page, format)
        };
        assert!(valid(&page).is_ok());
        assert_ne!(page.commits[0].id, page.tip);
        assert_ne!(page.scanned_commits, page.commits.len());
        let mut bad = page.clone();
        bad.scanned_commits = bad.commits.len();
        assert!(valid(&bad).is_err());
        bad = page.clone();
        bad.visited_commits -= 1;
        assert!(valid(&bad).is_err());
        bad = page.clone();
        bad.visited_parent_edges = 0;
        assert!(valid(&bad).is_err());
        bad = page.clone();
        bad.next_after = Some(1);
        assert!(valid(&bad).is_err());
        bad = page.clone();
        bad.path.push(b'x');
        assert!(valid(&bad).is_err());
        bad = page.clone();
        bad.root_reached = true;
        assert!(valid(&bad).is_err());
        bad = page.clone();
        bad.metadata_bytes = 0;
        assert!(valid(&bad).is_err());
        bad = page.clone();
        bad.tree_entries = options.limits.max_tree_entries + 1;
        assert!(valid(&bad).is_err());
        bad = page.clone();
        bad.cached_bytes = options.limits.max_cached_bytes + 1;
        assert!(valid(&bad).is_err());
        bad = page.clone();
        bad.commits[0].body[0] ^= 1;
        assert!(valid(&bad).is_err());
    }
}

#[test]
fn path_json_is_bounded_cancelable_and_does_not_claim_a_total() {
    use fgit_types::{RepositoryId, TenantId};
    use std::sync::atomic::{AtomicU64, Ordering};
    static NEXT: AtomicU64 = AtomicU64::new(0);
    let path = std::env::temp_dir().join(format!(
        "fg-first-parent-path-render-{}-{}",
        std::process::id(),
        NEXT.fetch_add(1, Ordering::Relaxed)
    ));
    let format = GitHashAlgorithm::Sha256;
    let (node, _) = OneNode::init(
        crate::NodeConfig::new(
            path.clone(),
            TenantId::from_bytes([0x33; 16]),
            RepositoryId::from_bytes([0x34; 16]),
        )
        .with_object_format(format)
        .with_worker_threads(2),
    )
    .unwrap();
    let (query, page) = sample(format);
    let body = render(&node, &query, head(), &page, MAX_REPLY_BYTES, &mut || true).unwrap();
    for field in [
        "\"type\":\"source_first_parent_path_log\"",
        "\"profile\":\"first-parent-path-prefix-v1\"",
        "\"path_selection\":\"changed-against-first-parent-v1\"",
        "\"path_hex\":\"61ff\"",
        "\"scanned_commits\":2",
        "\"visited_commits\":3",
        "\"page_complete\":true",
        "\"read_only\":true",
        "\"transaction_created\":false",
    ] {
        assert!(body.contains(field), "{field}");
    }
    assert!(!body.contains("total_commits") && !body.contains("next_after"));
    assert_eq!(
        render(&node, &query, head(), &page, body.len(), &mut || true).unwrap(),
        body
    );
    assert!(render(&node, &query, head(), &page, body.len() - 1, &mut || true).is_err());
    let mut polls = 0;
    assert!(
        render(&node, &query, head(), &page, MAX_REPLY_BYTES, &mut || {
            polls += 1;
            polls < 5
        })
        .is_err()
    );
    node.shutdown().unwrap();
    std::fs::remove_dir_all(path).unwrap();
}
