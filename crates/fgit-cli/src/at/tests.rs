//! Real authority movement and cancellation at the production read fences.
use super::*;
#[path = "../../../fgit-node/tests/fast_forward_command/fixture.rs"]
mod fixture;
use fgit_forge::event::pull_request::{PullRequestAction, PullRequestCommand};
use fgit_forge::{AggregateVersion, ExpectedVersion};
use fgit_types::GitHashAlgorithm;
use fixture::*;

fn close(node: &OneNode) {
    let request = node.request_context();
    let page = node
        .runtime()
        .block_on(node.read_pull_requests_in(&request, &Default::default(), 0, 1, None))
        .unwrap();
    let command = PullRequestCommand {
        number: PullRequestNumber::FIRST,
        expected_version: ExpectedVersion::Exactly(AggregateVersion::FIRST),
        action: PullRequestAction::Close,
        data: page.pull_requests[0].data.clone().unwrap(),
    };
    committed(
        node.runtime()
            .block_on(node.admit_pull_request_durable_in(
                &request,
                &session(b"snapshot-fence-close"),
                &command,
                Default::default(),
            ))
            .unwrap()
            .1,
    );
}

#[test]
fn actual_head_movement_refuses_initial_materialization_and_final_disclosure() {
    let scratch = Scratch::new();
    let fixture = fixture(&scratch.0, GitHashAlgorithm::Sha256, false);
    assert_ne!(fixture.source, fixture.target);
    let node = fixture.node;
    let request = node.request_context();
    let initial = node
        .runtime()
        .block_on(node.authenticate_authority_head_in(&request))
        .unwrap();
    let original = node
        .runtime()
        .block_on(read_in(
            &node,
            &request,
            &initial,
            PositionTarget::Latest,
            None,
            Some("prs"),
            None,
            false,
        ))
        .unwrap();
    assert!(
        matches!(original,CliOutcome::At(AtReport::PullRequests {pull_requests,..}) if pull_requests.len()==1 && pull_requests[0].2=="open")
    );
    close(&node);
    assert!(matches!(
        node.runtime()
            .block_on(ensure_current(&node, &request, &initial)),
        Err(CliRefusal::Snapshot(
            SnapshotRefusal::ConsistencyMismatch { .. }
        ))
    ));
    assert!(matches!(
        node.runtime().block_on(read_in(
            &node,
            &request,
            &initial,
            PositionTarget::Latest,
            None,
            Some("prs"),
            None,
            false
        )),
        Err(CliRefusal::Snapshot(
            SnapshotRefusal::ConsistencyMismatch { .. }
        ))
    ));
    let current = node
        .runtime()
        .block_on(node.authenticate_authority_head_in(&request))
        .unwrap();
    let closed = node
        .runtime()
        .block_on(read_in(
            &node,
            &request,
            &current,
            PositionTarget::Latest,
            None,
            Some("prs"),
            None,
            false,
        ))
        .unwrap();
    assert!(
        matches!(closed,CliOutcome::At(AtReport::PullRequests {pull_requests,..}) if pull_requests.len()==1 && pull_requests[0].2=="closed")
    );
    let cancelled = node.request_context();
    cancelled.cancel();
    assert!(
        node.runtime()
            .block_on(read_in(
                &node,
                &cancelled,
                &current,
                PositionTarget::Latest,
                None,
                Some("prs"),
                None,
                false
            ))
            .is_err()
    );
    assert_eq!(
        node.runtime()
            .block_on(node.authenticate_authority_head())
            .unwrap()
            .receipt(),
        current.receipt()
    );
    node.shutdown().unwrap();
}

#[test]
fn legacy_replay_orders_real_event_versions_and_refuses_conflicting_inventory() {
    let scratch = Scratch::new();
    let fixture = fixture(&scratch.0, GitHashAlgorithm::Sha1, false);
    assert_ne!(fixture.source, fixture.target);
    let node = fixture.node;
    close(&node);
    let request = node.request_context();
    let mut history = node
        .runtime()
        .block_on(node.snapshot_history_in(&request))
        .unwrap();
    // Exercise the projection's ordering function with authenticated event
    // bodies in inventory order. This rearranged vector is never published or
    // accepted as a substitute for the authority history walk.
    let mut events = history
        .iter()
        .flat_map(|batch| batch.forge_events.iter().cloned())
        .collect::<Vec<_>>();
    events.reverse();
    let last = history.last_mut().unwrap();
    last.forge_events = events;
    order_history(std::slice::from_mut(last), &request).unwrap();
    assert_eq!(last.forge_events.len(), 2);
    assert_eq!(last.forge_events[0].version, AggregateVersion::FIRST);
    assert_eq!(last.forge_events[1].version.get(), 2);
    let mut conflict = last.forge_events[1].clone();
    let ForgeEventPayload::PullRequestChangedNative(change) = &mut conflict.payload else {
        panic!("actual native lifecycle fixture")
    };
    change.data.title.push_str(" conflicting");
    last.forge_events.push(conflict);
    assert!(matches!(
        order_history(std::slice::from_mut(last), &request),
        Err(CliRefusal::Snapshot(
            SnapshotRefusal::ConsistencyMismatch { .. }
        ))
    ));
    node.shutdown().unwrap();
}

#[test]
fn reopen_conversation_and_line_comments_survive_restart_in_fg_at() {
    use fgit_authority::IdempotencyKey;
    use fgit_crypto::{GitObjectKind, git_object_id};
    use fgit_forge::event::pull_request::PullRequestData;
    use fgit_forge::event::pull_request_comment::{
        PullRequestCommentCommand, SourceCommentAnchor, SourceCommentComparison, SourceCommentSide,
        SourceCommentStatus,
    };
    use fgit_node::LoopbackReceiveSession;
    use fgit_types::{HeadGeneration, RefName};
    use std::fs;

    fn write_loose(
        root: &std::path::Path,
        format: GitHashAlgorithm,
        kind: GitObjectKind,
        label: &str,
        body: &[u8],
    ) -> GitOid {
        let oid = git_object_id(format, kind, body);
        let raw = [format!("{label} {}\0", body.len()).as_bytes(), body].concat();
        let len = u16::try_from(raw.len()).unwrap();
        let mut frame = vec![0x78, 0x01, 0x01];
        frame.extend(len.to_le_bytes());
        frame.extend((!len).to_le_bytes());
        frame.extend(&raw);
        let (a, b) = raw.iter().fold((1_u32, 0_u32), |(a, b), byte| {
            let a = (a + u32::from(*byte)) % 65_521;
            (a, (b + a) % 65_521)
        });
        frame.extend(((b << 16) | a).to_be_bytes());
        let name = oid.to_string();
        let dir = root.join("objects").join(&name[..2]);
        fs::create_dir_all(&dir).unwrap();
        fs::write(dir.join(&name[2..]), frame).unwrap();
        oid
    }

    let scratch = Scratch::new();
    let format = GitHashAlgorithm::Sha256;
    let (mut node, _) = OneNode::init(config(&scratch.0, format)).unwrap();
    node.bring_into_service(HeadGeneration::FIRST).unwrap();
    let src = scratch.0.join("src");
    fs::create_dir_all(src.join("refs/heads")).unwrap();
    fs::write(src.join("HEAD"), "ref: refs/heads/main\n").unwrap();
    fs::write(
        src.join("config"),
        "[core]\nrepositoryformatversion = 1\nbare = true\n[extensions]\nobjectformat = sha256\n",
    )
    .unwrap();
    let before_blob = write_loose(&src, format, GitObjectKind::Blob, "blob", b"one\ntwo\n");
    let after_bytes = b"one\ntwo updated\n";
    let after_blob = write_loose(&src, format, GitObjectKind::Blob, "blob", after_bytes);
    let before_tree = write_loose(
        &src,
        format,
        GitObjectKind::Tree,
        "tree",
        &[b"100644 lib.rs\0".as_slice(), before_blob.as_bytes()].concat(),
    );
    let after_tree = write_loose(
        &src,
        format,
        GitObjectKind::Tree,
        "tree",
        &[b"100644 lib.rs\0".as_slice(), after_blob.as_bytes()].concat(),
    );
    let target = write_loose(
        &src,
        format,
        GitObjectKind::Commit,
        "commit",
        format!(
            "tree {before_tree}\nauthor A <a@example.invalid> 1 +0000\ncommitter A <a@example.invalid> 1 +0000\n\nbase\n"
        )
        .as_bytes(),
    );
    let source = write_loose(
        &src,
        format,
        GitObjectKind::Commit,
        "commit",
        format!(
            "tree {after_tree}\nparent {target}\nauthor A <a@example.invalid> 2 +0000\ncommitter A <a@example.invalid> 2 +0000\n\nfeature\n"
        )
        .as_bytes(),
    );
    fs::write(src.join("refs/heads/main"), format!("{target}\n")).unwrap();
    fs::write(src.join("refs/heads/topic"), format!("{source}\n")).unwrap();

    let request = node.request_context();
    let imported = node
        .runtime()
        .block_on(node.import_loose_git_directory_durable_in(
            &request,
            &src,
            actor(1),
            b"at-comments-import",
        ))
        .unwrap();
    for cmd in imported.commands {
        committed(cmd.terminal);
    }
    let pr_data = PullRequestData {
        source_ref: RefName::try_new(b"refs/heads/topic").unwrap(),
        target_ref: RefName::try_new(b"refs/heads/main").unwrap(),
        source_tip: source,
        target_tip: target,
        title: "Reopen and comment PR".into(),
        body: "Exercise reopen, plain comment, and line anchor.".into(),
    };
    let admit_pr = |node: &OneNode, expected_version, action, key: &[u8]| {
        let req = node.request_context();
        let sess = LoopbackReceiveSession::authenticated(
            actor(1),
            IdempotencyKey::new(key.to_vec()).unwrap(),
        );
        committed(
            node.runtime()
                .block_on(node.admit_pull_request_durable_in(
                    &req,
                    &sess,
                    &PullRequestCommand {
                        number: PullRequestNumber::FIRST,
                        expected_version,
                        action,
                        data: pr_data.clone(),
                    },
                    Default::default(),
                ))
                .unwrap()
                .1,
        )
    };
    admit_pr(
        &node,
        ExpectedVersion::NewStream,
        PullRequestAction::Open,
        b"pr-open",
    );
    let closed_seq = admit_pr(
        &node,
        ExpectedVersion::Exactly(AggregateVersion::FIRST),
        PullRequestAction::Close,
        b"pr-close",
    )
    .decision_sequence;
    admit_pr(
        &node,
        ExpectedVersion::Exactly(AggregateVersion::try_new(2).unwrap()),
        PullRequestAction::Reopen,
        b"pr-reopen",
    );
    let plain_comment = PullRequestCommentCommand {
        number: PullRequestNumber::FIRST,
        expected_version: ExpectedVersion::NewStream,
        body: "Plain conversation comment".into(),
        anchor: None,
    };
    let req = node.request_context();
    let plain_seq = committed(
        node.runtime()
            .block_on(node.admit_pull_request_comment_durable_in(
                &req,
                &session(b"comment-1"),
                &plain_comment,
                Default::default(),
            ))
            .unwrap()
            .1,
    )
    .decision_sequence;
    let line_comment = PullRequestCommentCommand {
        number: PullRequestNumber::FIRST,
        expected_version: ExpectedVersion::Exactly(AggregateVersion::FIRST),
        body: "Line-anchored feedback on line 2".into(),
        anchor: Some(SourceCommentAnchor {
            pull_request_version: AggregateVersion::try_new(3).unwrap(),
            source_ref: pr_data.source_ref.clone(),
            target_ref: pr_data.target_ref.clone(),
            source_tip: source,
            target_tip: target,
            compared_base: target,
            comparison: SourceCommentComparison::Direct,
            path: b"lib.rs".to_vec(),
            side: SourceCommentSide::After,
            blob: after_blob,
            mode: 0o100644,
            byte_start: 4,
            byte_end: after_bytes.len() as u64,
            line_start: 1,
            line_count: 1,
        }),
    };
    committed(
        node.runtime()
            .block_on(node.admit_pull_request_comment_durable_in(
                &req,
                &session(b"comment-2"),
                &line_comment,
                Default::default(),
            ))
            .unwrap()
            .1,
    );
    node.shutdown().unwrap();

    // Reopen the persisted node from disk and verify fg at sees historical and latest state.
    let mut reopened = OneNode::open_existing(config(&scratch.0, format)).unwrap();
    let req = reopened.request_context();
    let head = reopened
        .runtime()
        .block_on(reopened.authenticate_authority_head_in(&req))
        .unwrap();
    reopened
        .bring_into_service(head.receipt().generation())
        .unwrap();

    // Historical position right after Close shows "closed" and 0 comments.
    let at_closed_prs = reopened
        .runtime()
        .block_on(read_in(
            &reopened,
            &req,
            &head,
            PositionTarget::Decision(closed_seq),
            None,
            Some("prs"),
            None,
            false,
        ))
        .unwrap();
    assert!(
        matches!(at_closed_prs, CliOutcome::At(AtReport::PullRequests { pull_requests, .. }) if pull_requests.len() == 1 && pull_requests[0].2 == "closed")
    );
    let at_closed_comments = reopened
        .runtime()
        .block_on(read_in(
            &reopened,
            &req,
            &head,
            PositionTarget::Decision(closed_seq),
            None,
            Some("comments"),
            Some(PullRequestNumber::FIRST),
            false,
        ))
        .unwrap();
    assert!(matches!(
        at_closed_comments,
        CliOutcome::At(AtReport::Comments {
            page: Some(page),
            ..
        }) if page.comments.is_empty() && page.discussion_version.is_none()
    ));

    // Historical position right after plain comment shows 1 comment.
    let at_plain = reopened
        .runtime()
        .block_on(read_in(
            &reopened,
            &req,
            &head,
            PositionTarget::Decision(plain_seq),
            None,
            Some("comments"),
            Some(PullRequestNumber::FIRST),
            false,
        ))
        .unwrap();
    assert!(matches!(
        at_plain,
        CliOutcome::At(AtReport::Comments {
            page: Some(page),
            ..
        }) if page.comments.len() == 1 && page.comments[0].body == "Plain conversation comment" && page.comments[0].anchor.is_none()
    ));

    // Latest position shows reopened PR ("open") and both plain + line-anchored comments.
    let latest_prs = reopened
        .runtime()
        .block_on(read_in(
            &reopened,
            &req,
            &head,
            PositionTarget::Latest,
            None,
            Some("prs"),
            None,
            false,
        ))
        .unwrap();
    assert!(
        matches!(latest_prs, CliOutcome::At(AtReport::PullRequests { pull_requests, .. }) if pull_requests.len() == 1 && pull_requests[0].2 == "open")
    );
    let latest_comments = reopened
        .runtime()
        .block_on(read_in(
            &reopened,
            &req,
            &head,
            PositionTarget::Latest,
            None,
            Some("comments"),
            Some(PullRequestNumber::FIRST),
            false,
        ))
        .unwrap();
    let CliOutcome::At(AtReport::Comments {
        page: Some(page), ..
    }) = latest_comments
    else {
        panic!("expected visible comments page")
    };
    assert_eq!(page.discussion_version.map(AggregateVersion::get), Some(2));
    assert_eq!(page.comments.len(), 2);
    assert_eq!(page.comments[0].body, "Plain conversation comment");
    assert!(page.comments[0].anchor.is_none());
    assert_eq!(page.comments[1].body, "Line-anchored feedback on line 2");
    let anchor = page.comments[1].anchor.as_ref().unwrap();
    assert_eq!(anchor.path, b"lib.rs");
    assert_eq!(anchor.line_start, 1);
    assert_eq!(anchor.line_count, 1);
    assert_eq!(anchor.blob, after_blob);
    assert_eq!(
        page.comments[1].anchor_status,
        Some(SourceCommentStatus::Exact)
    );
    reopened.shutdown().unwrap();
}
