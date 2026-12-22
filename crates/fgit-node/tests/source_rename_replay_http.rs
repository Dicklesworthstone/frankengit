#![forbid(unsafe_code)]
//! Exact file moves through real HTTP replay/rebase, native bundles and durable
//! admission. Every read must leave canonical authority and object storage alone.
#[path = "source_rebase_http/support.rs"]
pub mod support;
use fgit_crypto::{GitObjectKind, git_object_id};
use fgit_types::{GitHashAlgorithm, GitOid};
use support::*;

fn replay_form(history: &History) -> String {
    format!(
        "profile=path-v1&object_format={}&target_ref=refs/heads/main&source_ref=refs/heads/topic&expected_target={}&expected_source={}&commit={}&author=Replayer+%3Creplayer%40example.invalid%3E&timestamp=11&message=Explicit+rename+replay",
        history.source.algorithm().as_str(),
        history.onto,
        history.source,
        history.first
    )
}
fn moved_tree(
    node: &fgit_node::OneNode,
    format: GitHashAlgorithm,
    tree: GitOid,
    moved: &[u8],
    second: &[u8],
) {
    let mut expected = Vec::new();
    for (name, mode, bytes) in [
        (b"b".as_slice(), b"100644 ".as_slice(), second),
        (b"moved-\xfe".as_slice(), b"100755 ".as_slice(), moved),
        (
            b"onto".as_slice(),
            b"100644 ".as_slice(),
            b"onto-only\n".as_slice(),
        ),
    ] {
        expected.extend_from_slice(mode);
        expected.extend_from_slice(name);
        expected.push(0);
        let blob = git_object_id(format, GitObjectKind::Blob, bytes);
        expected.extend_from_slice(blob.as_bytes());
        assert_eq!(node.read_git_object(blob).unwrap().payload(), bytes);
    }
    assert_eq!(node.read_git_object(tree).unwrap().payload(), expected);
}

#[test]
fn exact_moves_are_opt_in_for_cherry_pick_and_revert_and_use_ordinary_publication() {
    for format in [GitHashAlgorithm::Sha1, GitHashAlgorithm::Sha256] {
        for (direction, mode, expected) in [
            ("cherry-pick", 3, b"source-a\n".as_slice()),
            ("revert", 5, b"base-a\n".as_slice()),
        ] {
            let root = Scratch::new();
            let (node, history) = fixture(&root, format, mode);
            let before = generation(&node);
            let credentials = root.0.join("credentials");
            let _ = configure(&node, &credentials);
            let action = format!("{direction}/prepare");
            let base = replay_form(&history);
            let explicit = format!("{base}&merge_profile=exact-renames-v1");
            let server = SourceServer::start(node, &credentials, 8);
            let legacy = post_form(&server.client, &action, 'a', &base, false); // 1
            status(&legacy, 409);
            assert_eq!(field(json(&legacy), "state"), "conflicted");
            assert_eq!(
                field(json(&legacy), "merge_profile"),
                "builtin-attributes-v1"
            );
            let path = post_form(
                &server.client,
                &action,
                'a',
                &format!("{base}&merge_profile=path-merge-v1"),
                false,
            ); // 2
            status(&path, 409);
            assert_eq!(
                json(&path).replace(
                    "\"merge_profile\":\"path-merge-v1\",",
                    "\"merge_profile\":\"builtin-attributes-v1\","
                ),
                json(&legacy)
            );
            let prepared = post_form(&server.client, &action, 'a', &explicit, false); // 3
            let (metadata, bundle) = extract_candidate(&prepared);
            assert_eq!(field(&metadata, "merge_profile"), "exact-renames-v1");
            assert_eq!(field(&metadata, "profile"), "path-v1");
            assert_eq!(field(&metadata, "direction"), direction);
            assert_eq!(
                prepared,
                post_form(&server.client, &action, 'a', &explicit, true)
            ); // 4
            status(
                &post_form(
                    &server.client,
                    &action,
                    'a',
                    &format!("{base}&merge_profile=recursive-path-merge-v1"),
                    false,
                ),
                400,
            ); // 5
            status(
                &post_form(
                    &server.client,
                    &action,
                    'a',
                    &format!("{explicit}&max_commits=1"),
                    false,
                ),
                413,
            ); // 6
            let stale = explicit.replace(
                &format!("expected_target={}", history.onto),
                &format!("expected_target={}", history.source),
            );
            status(&post_form(&server.client, &action, 'a', &stale, false), 409); // 7
            let candidate = GitOid::from_hex(format, field(&metadata, "candidate_commit")).unwrap();
            let tree = GitOid::from_hex(format, field(&metadata, "root_tree")).unwrap();
            let command = format!(
                "object_format={}&ref=refs/heads/main&expected_commit={}&candidate_commit={candidate}",
                format.as_str(),
                history.onto
            );
            status(
                &multipart(
                    &server.client,
                    "inspect",
                    'a',
                    &format!("{command}&merge_profile=exact-renames-v1"),
                    &bundle,
                    None,
                ),
                400,
            ); // 8
            assert_eq!(server.finish().accepted_sessions(), 8);

            let node = reopen(&root.config(format));
            assert_eq!(generation(&node), before);
            assert_eq!(tip(&node, b"refs/heads/main"), history.onto);
            assert!(node.read_git_object(candidate).is_err());
            let server = SourceServer::start(node, &credentials, 4);
            status(
                &multipart(&server.client, "inspect", 'a', &command, &bundle, None),
                200,
            ); // 1
            status(
                &multipart(
                    &server.client,
                    "apply",
                    'a',
                    &command,
                    &bundle,
                    Some("rename-replay"),
                ),
                403,
            ); // 2
            let applied = multipart(
                &server.client,
                "apply",
                'b',
                &command,
                &bundle,
                Some("rename-replay"),
            ); // 3
            status(&applied, 200);
            assert!(json(&applied).contains("\"outcome\":\"committed\""));
            assert_eq!(
                applied,
                multipart(
                    &server.client,
                    "apply",
                    'b',
                    &command,
                    &bundle,
                    Some("rename-replay")
                )
            ); // 4
            assert_eq!(server.finish().accepted_sessions(), 4);

            let node = reopen(&root.config(format));
            assert_eq!(generation(&node), before + 1);
            assert_eq!(tip(&node, b"refs/heads/main"), candidate);
            assert_eq!(tip(&node, b"refs/heads/topic"), history.source);
            moved_tree(&node, format, tree, expected, b"base-b\n");
            let object = node.read_git_object(candidate).unwrap();
            let body = std::str::from_utf8(object.payload()).unwrap();
            assert_eq!(
                body.lines()
                    .filter(|line| line.starts_with("parent "))
                    .count(),
                1
            );
            assert!(body.contains(&format!("parent {}\n", history.onto)));
            drop(object);
            let server = SourceServer::start(node, &credentials, 1);
            assert_eq!(
                applied,
                multipart(
                    &server.client,
                    "apply",
                    'b',
                    &command,
                    &bundle,
                    Some("rename-replay")
                )
            );
            assert_eq!(server.finish().accepted_sessions(), 1);
        }
    }
}

#[test]
fn whole_series_and_original_bound_resolution_keep_the_explicit_rename_profile() {
    for format in [GitHashAlgorithm::Sha1, GitHashAlgorithm::Sha256] {
        for mode in [3, 4] {
            let root = Scratch::new();
            let (node, history) = fixture(&root, format, mode);
            let before = generation(&node);
            let credentials = root.0.join("credentials");
            let _ = configure(&node, &credentials);
            let base = prepare_form(&history);
            let explicit = format!("{base}&merge_profile=exact-renames-v1");
            let count = if mode == 4 { 8 } else { 5 };
            let server = SourceServer::start(node, &credentials, count);
            let legacy = post_form(&server.client, "rebase/prepare", 'a', &base, false); // 1
            status(&legacy, 409);
            assert_eq!(
                field(json(&legacy), "stopped_commit"),
                history.first.to_string()
            );
            assert_eq!(
                field(json(&legacy), "merge_profile"),
                "builtin-attributes-v1"
            );
            let first = post_form(&server.client, "rebase/prepare", 'a', &explicit, true); // 2
            status(
                &post_form(
                    &server.client,
                    "rebase/prepare",
                    'a',
                    &format!("{explicit}&max_commits=1"),
                    false,
                ),
                413,
            ); // 3
            status(
                &post_form(
                    &server.client,
                    "rebase/prepare",
                    'a',
                    &format!("{base}&merge_profile=builtin-attributes-v2"),
                    false,
                ),
                400,
            ); // 4
            let prepared = if mode == 4 {
                status(&first, 409);
                assert_eq!(field(json(&first), "merge_profile"), "exact-renames-v1");
                assert_eq!(
                    field(json(&first), "stopped_commit"),
                    history.source.to_string()
                );
                assert_eq!(numeric(json(&first), "step_count"), 1);
                assert!(json(&first).contains("\"candidate_commit\":null"));
                assert!(json(&first).contains("\"bundle\":null"));
                let pinned = format!(
                    "{explicit}&expected_head={}&resolution={}:62:theirs",
                    encode(field(json(&first), "snapshot_token").as_bytes()),
                    history.source
                );
                let resolved = post_form(&server.client, "rebase/resolve", 'a', &pinned, false); // 5
                let downgraded = post_form(
                    &server.client,
                    "rebase/resolve",
                    'a',
                    &pinned.replace(
                        "merge_profile=exact-renames-v1",
                        "merge_profile=path-merge-v1",
                    ),
                    false,
                ); // 6
                status(&downgraded, 409);
                assert_eq!(
                    field(json(&downgraded), "stopped_commit"),
                    history.first.to_string()
                );
                assert!(json(&downgraded).contains("\"bundle\":null"));
                let stale = pinned.replace(
                    &format!(
                        "expected_head={}",
                        encode(field(json(&first), "snapshot_token").as_bytes())
                    ),
                    &format!("expected_head=alg:1:{}", "ab".repeat(32)),
                );
                status(
                    &post_form(&server.client, "rebase/resolve", 'a', &stale, false),
                    409,
                ); // 7
                assert_eq!(
                    resolved,
                    post_form(&server.client, "rebase/resolve", 'a', &pinned, true)
                ); // 8
                resolved
            } else {
                assert_eq!(
                    first,
                    post_form(&server.client, "rebase/prepare", 'a', &explicit, false)
                ); // 5
                first
            };
            let (metadata, bundle) = extract_candidate(&prepared);
            assert_eq!(field(&metadata, "profile"), "linear-v1");
            assert_eq!(field(&metadata, "merge_profile"), "exact-renames-v1");
            assert_eq!(numeric(&metadata, "step_count"), 2);
            assert!(metadata.contains("\"series_complete\":true"));
            if mode == 4 {
                assert_eq!(numeric(&metadata, "resolution_consumed_commits"), 1);
            }
            let candidate = GitOid::from_hex(format, field(&metadata, "candidate_commit")).unwrap();
            let intermediate = GitOid::from_hex(format, field(&metadata, "rewritten")).unwrap();
            let tree = GitOid::from_hex(format, field(&metadata, "root_tree")).unwrap();
            assert_eq!(server.finish().accepted_sessions(), count);

            let node = reopen(&root.config(format));
            assert_eq!(generation(&node), before);
            assert_eq!(tip(&node, b"refs/heads/topic"), history.source);
            assert!(node.read_git_object(candidate).is_err());
            assert!(node.read_git_object(intermediate).is_err());
            let command = apply_form(&history, candidate);
            let server = SourceServer::start(node, &credentials, 2);
            let applied = multipart(
                &server.client,
                "rebase/apply",
                'b',
                &command,
                &bundle,
                Some("rename-rebase"),
            );
            status(&applied, 200);
            assert!(json(&applied).contains("\"outcome\":\"committed\""));
            assert_eq!(
                applied,
                multipart(
                    &server.client,
                    "rebase/apply",
                    'b',
                    &command,
                    &bundle,
                    Some("rename-rebase")
                )
            );
            assert_eq!(server.finish().accepted_sessions(), 2);

            let node = reopen(&root.config(format));
            assert_eq!(generation(&node), before + 1);
            assert_eq!(tip(&node, b"refs/heads/topic"), candidate);
            assert_eq!(tip(&node, b"refs/heads/main"), history.onto);
            moved_tree(&node, format, tree, b"source-a\n", b"source-b\n");
            for (id, parent, message) in [
                (intermediate, history.onto, "first original message"),
                (candidate, intermediate, "second original message"),
            ] {
                let object = node.read_git_object(id).unwrap();
                let body = std::str::from_utf8(object.payload()).unwrap();
                assert!(body.contains(&format!("parent {parent}\n")));
                assert!(body.contains("author Original <original@example.invalid> 5 -0330\n"));
                assert!(body.ends_with(&format!("\n\n{message}\n")));
            }
            let server = SourceServer::start(node, &credentials, 1);
            assert_eq!(
                applied,
                multipart(
                    &server.client,
                    "rebase/apply",
                    'b',
                    &command,
                    &bundle,
                    Some("rename-rebase")
                )
            );
            assert_eq!(server.finish().accepted_sessions(), 1);
        }
    }
}
