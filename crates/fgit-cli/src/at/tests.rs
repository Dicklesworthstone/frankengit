//! Real authority movement and cancellation at the production read fences.
use super::*;
#[path = "../../../fgit-node/tests/fast_forward_command/fixture.rs"]
mod fixture;
use fgit_forge::event::pull_request::{PullRequestAction, PullRequestCommand};
use fgit_forge::{AggregateVersion, ExpectedVersion};
use fgit_types::GitHashAlgorithm;
use fixture::*;

async fn read_in(
    node: &OneNode,
    request: &NodeRequestContext,
    initial: &AuthenticatedHead,
    target: PositionTarget,
    diff_target: Option<PositionTarget>,
    subcommand: Option<&str>,
    pr_number: Option<PullRequestNumber>,
    actor: Option<PrincipalId>,
) -> Result<CliOutcome, CliRefusal> {
    super::read_in(
        node,
        request,
        initial,
        AtQuery {
            target,
            diff_target,
            subcommand,
            pr_number,
            actor,
            pin: false,
        },
    )
    .await
}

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
            None,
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
            None,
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
            None,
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
                None,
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
            None,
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
            None,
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
            None,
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
            None,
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
            None,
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

#[test]
fn fg_at_projects_across_checkpoint_and_policy_epoch_transitions() {
    use fgit_authority::IdempotencyKey;
    use fgit_forge::event::protection::{ProtectionCommand, ReviewProtection};
    use fgit_node::LoopbackReceiveSession;
    use fgit_node::outcome_checkpoint::RepositoryCheckpointLimits;
    use fgit_types::{DecisionSequence, PolicyEpoch};

    let scratch = Scratch::new();
    let fixture = fixture(&scratch.0, GitHashAlgorithm::Sha1, false);
    let node = fixture.node;
    let request = node.request_context();

    // Capture pre-checkpoint open decision (decision 2: import=1, pr-open=2).
    let pre_checkpoint_head = node
        .runtime()
        .block_on(node.authenticate_authority_head_in(&request))
        .unwrap();
    let pre_checkpoint_seq = pre_checkpoint_head
        .body()
        .unwrap()
        .latest_decision_sequence
        .expect("pre-checkpoint decision exists");

    // Close the PR, then activate a FullClosure repository checkpoint.
    close(&node);
    let cp = node
        .runtime()
        .block_on(node.checkpoint_repository_in(&request, RepositoryCheckpointLimits::default()))
        .expect("checkpoint repository succeeds");
    assert!(cp.published);

    // Advance policy epoch via canonical review protection installation after the checkpoint.
    let after_cp_head = node
        .runtime()
        .block_on(node.authenticate_authority_head_in(&request))
        .unwrap();
    let before_epoch = after_cp_head.body().unwrap().policy_epoch;
    let prot_session = LoopbackReceiveSession::authenticated(
        actor(1),
        IdempotencyKey::new(b"fg038c-prot-bump".to_vec()).unwrap(),
    );
    committed(
        node.runtime()
            .block_on(node.admit_review_protection_durable_in(
                &request,
                &prot_session,
                &ProtectionCommand {
                    expected_version: ExpectedVersion::NewStream,
                    expected_epoch: before_epoch,
                    protection: ReviewProtection {
                        administrators: vec![actor(1)],
                        branches: Vec::new(),
                        ref_policy: None,
                    },
                },
                Default::default(),
            ))
            .expect("install review protection")
            .1,
    );

    let current = node
        .runtime()
        .block_on(node.authenticate_authority_head_in(&request))
        .unwrap();
    let current_epoch = current.body().unwrap().policy_epoch;
    assert!(
        current_epoch.get() > before_epoch.get(),
        "policy epoch must advance"
    );

    // Pre-checkpoint, pre-policy-epoch summary, PR list, and diff MUST ALL succeed
    // and report historical policy epoch as data!
    let summary = node
        .runtime()
        .block_on(read_in(
            &node,
            &request,
            &current,
            PositionTarget::Decision(pre_checkpoint_seq),
            None,
            None,
            None,
            None,
        ))
        .expect("pre-checkpoint fg at summary must succeed");
    let CliOutcome::At(AtReport::Summary {
        snapshot_summary,
        prs_count,
        ..
    }) = summary
    else {
        panic!("expected summary report");
    };
    assert_eq!(prs_count, 1);
    assert!(
        snapshot_summary.contains(&format!("Policy Epoch: {}", before_epoch.get())),
        "historical policy epoch must remain visible as data: {snapshot_summary}"
    );
    assert_eq!(before_epoch, PolicyEpoch::try_new(1).unwrap());

    // The capsule covers the predecessor. Its publication advanced the
    // generation without advancing the decision sequence. Both positions
    // must still be individually addressable after the policy change.
    let capsule = PositionTarget::Capsule(cp.capsule_id);
    let activated = PositionTarget::Head(cp.published_head);
    let covered = PositionTarget::Head(cp.source_head);
    assert_ne!(covered, activated);
    let at = |target, other, verb| {
        node.runtime().block_on(read_in(
            &node, &request, &current, target, other, verb, None, None,
        ))
    };
    let covered_seq = after_cp_head
        .body()
        .unwrap()
        .latest_decision_sequence
        .unwrap();
    for (position, expected_head, generation) in [
        (capsule, cp.source_head, cp.generation.get() - 1),
        (covered, cp.source_head, cp.generation.get() - 1),
        (activated, cp.published_head, cp.generation.get()),
    ] {
        assert_eq!(
            crate::parse_position_target(&position.to_string()).unwrap(),
            position
        );
        let CliOutcome::At(AtReport::Summary {
            head_id,
            target,
            decision_sequence,
            snapshot_summary,
            prs_count,
            ..
        }) = at(position, None, None).unwrap()
        else {
            panic!("expected a positioned snapshot");
        };
        assert_eq!(
            head_id,
            encode_derived_id(expected_head.as_internal_object_id())
        );
        assert_eq!(target, position.to_string());
        assert_eq!(decision_sequence, Some(covered_seq.get()));
        assert_eq!(prs_count, 1);
        assert!(snapshot_summary.contains(&format!("Head: {expected_head} (gen {generation})")));
        assert!(snapshot_summary.contains(&format!(
            "Retention Root: {}",
            after_cp_head.body().unwrap().retention_root
        )));
        assert!(snapshot_summary.contains(&format!("Policy Epoch: {}", before_epoch.get())));
        let reviews = |number| {
            node.runtime()
                .block_on(read_in(
                    &node,
                    &request,
                    &current,
                    position,
                    None,
                    Some("reviews"),
                    Some(number),
                    None,
                ))
                .unwrap()
        };
        assert!(matches!(
            reviews(PullRequestNumber::FIRST),
            CliOutcome::At(AtReport::Reviews { page: Some(page), .. })
                if page.source_head == expected_head && page.policy_epoch == before_epoch
                    && page.pull_request_version.get() == 2 && page.reviews.is_empty()
        ));
        assert!(matches!(
            reviews(PullRequestNumber::try_new(2).unwrap()),
            CliOutcome::At(AtReport::Reviews { page: None, .. })
        ));
        assert!(matches!(
            at(position, None, Some("prs")).unwrap(),
            CliOutcome::At(AtReport::PullRequests { pull_requests, .. })
                if pull_requests.len() == 1 && pull_requests[0].2 == "closed"
        ));
    }
    for (from, to, expected) in [
        (capsule, activated, 0),
        (activated, capsule, 0),
        (PositionTarget::Decision(pre_checkpoint_seq), capsule, 1),
        (capsule, PositionTarget::Decision(pre_checkpoint_seq), 1),
    ] {
        assert!(matches!(
            at(from, Some(to), Some("diff")).unwrap(),
            CliOutcome::At(AtReport::Diff { ref_changes_count: 0, pr_changes_count, .. })
                if pr_changes_count == expected
        ));
    }
    let compact = format!(
        "capsule:{}",
        encode_derived_id(cp.capsule_id.as_internal_object_id())
    );
    assert_eq!(crate::parse_position_target(&compact).unwrap(), capsule);
    let missing =
        crate::parse_position_target(&format!("capsule:alg:2:{}", "ab".repeat(32))).unwrap();
    for (target, other, verb) in [
        (missing, None, None),
        (activated, Some(missing), Some("diff")),
    ] {
        assert!(matches!(
            at(target, other, verb),
            Err(CliRefusal::Snapshot(SnapshotRefusal::TargetNotFound { target })) if target == missing
        ));
    }

    let pre_prs = node
        .runtime()
        .block_on(read_in(
            &node,
            &request,
            &current,
            PositionTarget::Decision(pre_checkpoint_seq),
            None,
            Some("prs"),
            None,
            None,
        ))
        .expect("pre-checkpoint fg at prs must succeed");
    assert!(
        matches!(pre_prs, CliOutcome::At(AtReport::PullRequests { pull_requests, .. }) if pull_requests.len() == 1 && pull_requests[0].2 == "open")
    );

    let diff = node
        .runtime()
        .block_on(read_in(
            &node,
            &request,
            &current,
            PositionTarget::Decision(DecisionSequence::try_new(1).unwrap()),
            Some(PositionTarget::Latest),
            Some("diff"),
            None,
            None,
        ))
        .expect("pre-checkpoint to latest diff must succeed");
    assert!(matches!(
        diff,
        CliOutcome::At(AtReport::Diff {
            pr_changes_count: 1,
            ..
        })
    ));
    node.shutdown().unwrap();
}

#[test]
fn snapshot_selectors_round_trip_without_crossing_domains_or_versions() {
    use crate::parse_position_target;
    let hex = "ab".repeat(32);
    for prefix in ["head", "commit", "capsule"] {
        let target = parse_position_target(&format!("{prefix}:alg:2:{hex}")).unwrap();
        let display = target.to_string();
        assert_eq!(parse_position_target(&display).unwrap(), target);
        for invalid in [
            display.replace("/v1.0/", "/v2.0/"),
            display.replace("/alg:2/", "/alg:02/"),
            display.replace(&hex, &hex.to_uppercase()),
            format!("{display}/extra"),
            display.replacen(prefix, if prefix == "head" { "capsule" } else { "head" }, 1),
            format!(
                "{prefix}:alg:2:{}",
                "ef".repeat(fgit_types::hash::MAX_DIGEST_LEN + 1)
            ),
        ] {
            assert!(
                matches!(
                    parse_position_target(&invalid),
                    Err(CliRefusal::InvalidPosition(_))
                ),
                "{invalid}"
            );
        }
    }
}

#[test]
fn fg_at_enforces_current_canonical_authorization_and_prevents_revoked_disclosure() {
    use fgit_authority::IdempotencyKey;
    use fgit_forge::AccountNumber;
    use fgit_forge::event::account::{
        AccountAction, AccountCommand, AccountIdentityKey, AccountKind,
    };
    use fgit_forge::event::repository_access::{CollaboratorPermission, RepositoryVisibility};
    use fgit_node::{DeprovisionPrincipalRequest, LoopbackReceiveSession};
    use fgit_types::DecisionSequence;

    let scratch = Scratch::new();
    let fixture = fixture(&scratch.0, GitHashAlgorithm::Sha256, false);
    let node = fixture.node;
    let request = node.request_context();
    let owner = actor(1);
    let collab = actor(2);
    let outsider = actor(3);
    let repo_id = node.repository_id();

    let sess = |p, k: &str| {
        LoopbackReceiveSession::authenticated(
            p,
            IdempotencyKey::new(k.as_bytes().to_vec()).unwrap(),
        )
    };
    let acct1 = AccountNumber::try_new(1).unwrap();
    let acct2 = AccountNumber::try_new(2).unwrap();

    // Create owner and collaborator accounts, assign repository ownership (private), grant then revoke collaborator.
    committed(
        node.runtime()
            .block_on(node.admit_account_durable_in(
                &request,
                &sess(owner, "acct-owner"),
                &AccountCommand {
                    number: acct1,
                    expected_version: ExpectedVersion::NewStream,
                    action: AccountAction::Create {
                        principal: owner,
                        kind: AccountKind::Human,
                        identity: AccountIdentityKey::OperatorHandle {
                            handle: "owner".to_owned(),
                        },
                    },
                },
                Default::default(),
            ))
            .expect("create owner")
            .1,
    );
    committed(
        node.runtime()
            .block_on(node.admit_account_durable_in(
                &request,
                &sess(owner, "acct-collab"),
                &AccountCommand {
                    number: acct2,
                    expected_version: ExpectedVersion::NewStream,
                    action: AccountAction::Create {
                        principal: collab,
                        kind: AccountKind::Human,
                        identity: AccountIdentityKey::OperatorHandle {
                            handle: "collab".to_owned(),
                        },
                    },
                },
                Default::default(),
            ))
            .expect("create collab")
            .1,
    );
    committed(
        node.runtime()
            .block_on(node.assign_repository_owner_in(
                &request,
                &sess(owner, "assign-owner"),
                repo_id,
                acct1,
                "/owner/repo.git".to_owned(),
                Default::default(),
            ))
            .expect("assign repo owner")
            .1,
    );
    committed(
        node.runtime()
            .block_on(node.set_repository_visibility_in(
                &request,
                &sess(owner, "set-private"),
                repo_id,
                RepositoryVisibility::Private,
                None,
                Default::default(),
            ))
            .expect("set private")
            .1,
    );
    committed(
        node.runtime()
            .block_on(node.grant_repository_collaborator_in(
                &request,
                &sess(owner, "grant-collab"),
                repo_id,
                acct2,
                CollaboratorPermission::Read,
                None,
                Default::default(),
            ))
            .expect("grant collaborator")
            .1,
    );

    // Permitted twin WHILE collaborator holds access: historical read succeeds!
    let head_while_granted = node
        .runtime()
        .block_on(node.authenticate_authority_head_in(&request))
        .unwrap();
    let granted_seq = head_while_granted
        .body()
        .unwrap()
        .latest_decision_sequence
        .unwrap();
    assert!(
        node.runtime()
            .block_on(read_in(
                &node,
                &request,
                &head_while_granted,
                PositionTarget::Decision(DecisionSequence::try_new(1).unwrap()),
                None,
                Some("refs"),
                None,
                Some(collab),
            ))
            .is_ok(),
        "active collaborator must be permitted to read historical snapshot"
    );

    // Now revoke collaborator access!
    committed(
        node.runtime()
            .block_on(node.revoke_repository_collaborator_in(
                &request,
                &sess(owner, "revoke-collab"),
                repo_id,
                acct2,
                None,
                Default::default(),
            ))
            .expect("revoke collaborator")
            .1,
    );

    let head_after_revoke = node
        .runtime()
        .block_on(node.authenticate_authority_head_in(&request))
        .unwrap();
    // Revoked collaborator MUST be denied even at `granted_seq` when they historically held access!
    for target in [
        PositionTarget::Decision(DecisionSequence::try_new(1).unwrap()),
        PositionTarget::Decision(granted_seq),
        PositionTarget::Latest,
    ] {
        assert!(
            matches!(
                node.runtime().block_on(read_in(
                    &node,
                    &request,
                    &head_after_revoke,
                    target,
                    None,
                    Some("refs"),
                    None,
                    Some(collab),
                )),
                Err(CliRefusal::Snapshot(SnapshotRefusal::AccessDenied { .. }))
            ),
            "revoked collaborator must be refused at {target}"
        );
    }
    // Outsider MUST also be denied.
    assert!(matches!(
        node.runtime().block_on(read_in(
            &node,
            &request,
            &head_after_revoke,
            PositionTarget::Decision(DecisionSequence::try_new(1).unwrap()),
            None,
            None,
            None,
            Some(outsider),
        )),
        Err(CliRefusal::Snapshot(SnapshotRefusal::AccessDenied { .. }))
    ));
    // Permitted twin: owner STILL reads historical decision:1 and observes historical policy as data!
    let owner_summary = node
        .runtime()
        .block_on(read_in(
            &node,
            &request,
            &head_after_revoke,
            PositionTarget::Decision(DecisionSequence::try_new(1).unwrap()),
            None,
            None,
            None,
            Some(owner),
        ))
        .expect("owner must retain historical read access");
    assert!(matches!(
        owner_summary,
        CliOutcome::At(AtReport::Summary { ref snapshot_summary, .. })
            if snapshot_summary.contains("Policy Epoch: 1")
    ));

    // Also prove deprovisioned principal is refused even if repo becomes Public!
    committed(
        node.runtime()
            .block_on(node.set_repository_visibility_in(
                &request,
                &sess(owner, "set-public"),
                repo_id,
                RepositoryVisibility::Public,
                None,
                Default::default(),
            ))
            .expect("set public")
            .1,
    );
    let deprov = node
        .runtime()
        .block_on(node.deprovision_principal_in(
            &request,
            &sess(owner, "deprov-outsider"),
            &DeprovisionPrincipalRequest {
                target_principal: outsider,
                reason: "offboarded".to_owned(),
                http_credentials_files: Vec::new(),
                ssh_deploy_keys_files: Vec::new(),
                target_repositories: Vec::new(),
            },
            Default::default(),
        ))
        .expect("deprovision outsider");
    assert!(deprov.receipt.containment_failures.is_empty());
    let head_after_deprov = node
        .runtime()
        .block_on(node.authenticate_authority_head_in(&request))
        .unwrap();
    assert!(matches!(
        node.runtime().block_on(read_in(
            &node,
            &request,
            &head_after_deprov,
            PositionTarget::Decision(DecisionSequence::try_new(1).unwrap()),
            None,
            Some("refs"),
            None,
            Some(outsider),
        )),
        Err(CliRefusal::Snapshot(SnapshotRefusal::AccessDenied { .. }))
    ));
    // Active non-deprovisioned collaborator can read public repo again (permitted twin).
    assert!(
        node.runtime()
            .block_on(read_in(
                &node,
                &request,
                &head_after_deprov,
                PositionTarget::Decision(DecisionSequence::try_new(1).unwrap()),
                None,
                Some("refs"),
                None,
                Some(collab),
            ))
            .is_ok()
    );
    node.shutdown().unwrap();
}
