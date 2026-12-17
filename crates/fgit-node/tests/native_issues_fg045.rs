#![forbid(unsafe_code)]
//! Integration tests for FG-045: typed cross-references, real `fgit-doc`
//! comment anchors, and wipe-and-rebuild notification inbox equivalence across
//! both SHA-1 and SHA-256 repositories.

use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

use fgit_admission::AdmissionLimits;
use fgit_authority::IdempotencyKey;
use fgit_forge::event::issue::{
    CrossReferenceTarget, IssueAction, IssueCommand, IssueCommentAnchor,
};
use fgit_forge::event::notification::{
    NotificationAction, NotificationCommand, NotificationMode, NotificationTarget,
    NotificationTargetKind,
};
use fgit_forge::{
    AggregateVersion, DiscussionNumber, ExpectedVersion, ForgeEventPayload, IssueNumber,
    PullRequestNumber,
};
use fgit_node::{InboxSyncOutcome, LoopbackReceiveSession, NodeConfig, OneNode};
use fgit_types::{
    DecisionOutcome, GitHashAlgorithm, GitOid, GitOidSha1, GitOidSha256, HeadGeneration,
    PrincipalId, RefusalCode, RepositoryId, TenantId,
};

static NEXT: AtomicU64 = AtomicU64::new(0);

struct Scratch(PathBuf);

impl Scratch {
    fn new() -> Self {
        let path = std::env::temp_dir().join(format!(
            "fg-native-issues-fg045-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir_all(&path).unwrap();
        Self(path)
    }

    fn config(&self, format: GitHashAlgorithm) -> NodeConfig {
        NodeConfig::new(
            self.0.join("node"),
            TenantId::from_bytes([0xe1; 16]),
            RepositoryId::from_bytes([0xe2; 16]),
        )
        .with_object_format(format)
        .with_worker_threads(2)
    }

    fn init_node(&self, format: GitHashAlgorithm) -> OneNode {
        let (mut node, _) = OneNode::init(self.config(format)).unwrap();
        node.bring_into_service(HeadGeneration::FIRST).unwrap();
        node
    }

    fn reopen_node(&self, format: GitHashAlgorithm) -> OneNode {
        let mut node = OneNode::open_existing(self.config(format)).unwrap();
        node.bring_into_service(HeadGeneration::FIRST).unwrap();
        node
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn session(principal: PrincipalId, key: &str) -> LoopbackReceiveSession {
    LoopbackReceiveSession::authenticated(
        principal,
        IdempotencyKey::new(key.as_bytes().to_vec()).unwrap(),
    )
}

const fn commit_oid_for(format: GitHashAlgorithm, byte: u8) -> GitOid {
    match format {
        GitHashAlgorithm::Sha1 => GitOid::Sha1(GitOidSha1::from_bytes([byte; 20])),
        GitHashAlgorithm::Sha256 => GitOid::Sha256(GitOidSha256::from_bytes([byte; 32])),
    }
}

const fn other_format(format: GitHashAlgorithm) -> GitHashAlgorithm {
    match format {
        GitHashAlgorithm::Sha1 => GitHashAlgorithm::Sha256,
        GitHashAlgorithm::Sha256 => GitHashAlgorithm::Sha1,
    }
}

fn admit_issue(
    node: &OneNode,
    principal: PrincipalId,
    key: &str,
    command: &IssueCommand,
) -> DecisionOutcome {
    let (_tx, terminal) = node
        .runtime()
        .block_on(node.admit_issue_durable_in(
            &node.request_context(),
            &session(principal, key),
            command,
            AdmissionLimits::default(),
        ))
        .unwrap();
    terminal.outcome
}

#[test]
fn typed_cross_references_doc_anchors_and_inbox_rebuild_hold_across_hash_formats() {
    let author = PrincipalId::from_bytes([0xa1; 16]);
    let reviewer = PrincipalId::from_bytes([0xb2; 16]);

    for format in [GitHashAlgorithm::Sha1, GitHashAlgorithm::Sha256] {
        let scratch = Scratch::new();
        let node = scratch.init_node(format);
        let body = "# Heading\n\nFixes #2 and references PR #9 and commit deadbeef.\nSecond paragraph with café.\n";

        // 1. Open issue #1 with text mentioning #2 / PR #9: raw text MUST NOT create cross-references.
        let open_cmd = IssueCommand {
            number: IssueNumber::FIRST,
            expected_version: ExpectedVersion::NewStream,
            action: IssueAction::Open {
                title: "Typed edges and doc anchors".into(),
                body: body.into(),
                labels: vec!["bug".into()],
            },
        };
        assert!(matches!(
            admit_issue(&node, author, "open-1", &open_cmd),
            DecisionOutcome::Committed { .. }
        ));
        let page = node
            .runtime()
            .block_on(node.read_issues_in(&node.request_context(), 0, 10, None))
            .unwrap();
        assert_eq!(page.issues.len(), 1);
        assert!(
            page.issues[0].cross_references.is_empty(),
            "raw text mentioning #2/PR #9 must never create typed cross-reference edges"
        );

        // 2. Add typed cross-references (PR, Issue #2, Discussion, Commit).
        let pr_target = CrossReferenceTarget::PullRequest(PullRequestNumber::try_new(9).unwrap());
        let issue2_target = CrossReferenceTarget::Issue(IssueNumber::try_new(2).unwrap());
        let disc_target = CrossReferenceTarget::Discussion(DiscussionNumber::try_new(3).unwrap());
        let commit_target = CrossReferenceTarget::Commit(commit_oid_for(format, 0x42));

        for (step, (target, note)) in [
            (pr_target.clone(), "implemented fix"),
            (issue2_target.clone(), "blocked by"),
            (disc_target.clone(), "design thread"),
            (commit_target.clone(), "repro commit"),
        ]
        .into_iter()
        .enumerate()
        {
            let version = AggregateVersion::try_new((step as u64) + 1).unwrap();
            let outcome = admit_issue(
                &node,
                author,
                &format!("link-{step}"),
                &IssueCommand {
                    number: IssueNumber::FIRST,
                    expected_version: ExpectedVersion::Exactly(version),
                    action: IssueAction::AddCrossReference {
                        target: target.clone(),
                        note: note.into(),
                    },
                },
            );
            assert!(
                matches!(outcome, DecisionOutcome::Committed { .. }),
                "expected commit for {target:?}, got {outcome:?}"
            );
        }

        // Refusal: self-reference (#1 -> Issue #1) fails before seal, duplicate edge refuses
        // ProtectedRefTransitionDenied, and cross-format commit OID fails ObjectFormatMismatch.
        let v5 = AggregateVersion::try_new(5).unwrap();
        assert!(
            node.runtime()
                .block_on(node.admit_issue_durable_in(
                    &node.request_context(),
                    &session(author, "self-ref"),
                    &IssueCommand {
                        number: IssueNumber::FIRST,
                        expected_version: ExpectedVersion::Exactly(v5),
                        action: IssueAction::AddCrossReference {
                            target: CrossReferenceTarget::Issue(IssueNumber::FIRST),
                            note: String::new(),
                        },
                    },
                    AdmissionLimits::default(),
                ))
                .is_err(),
            "self-reference must fail closed"
        );
        assert!(matches!(
            admit_issue(
                &node,
                author,
                "dup-ref",
                &IssueCommand {
                    number: IssueNumber::FIRST,
                    expected_version: ExpectedVersion::Exactly(v5),
                    action: IssueAction::AddCrossReference {
                        target: pr_target.clone(),
                        note: "duplicate".into(),
                    },
                },
            ),
            DecisionOutcome::Refused {
                code: RefusalCode::ProtectedRefTransitionDenied,
                ..
            }
        ));
        let wrong_commit = CrossReferenceTarget::Commit(commit_oid_for(other_format(format), 0x99));
        let wrong_format_res = node.runtime().block_on(node.admit_issue_durable_in(
            &node.request_context(),
            &session(author, "wrong-format-commit"),
            &IssueCommand {
                number: IssueNumber::FIRST,
                expected_version: ExpectedVersion::Exactly(v5),
                action: IssueAction::AddCrossReference {
                    target: wrong_commit,
                    note: String::new(),
                },
            },
            AdmissionLimits::default(),
        ));
        assert!(
            wrong_format_res.is_err()
                || matches!(
                    wrong_format_res,
                    Ok((_, terminal))
                        if matches!(
                            terminal.outcome,
                            DecisionOutcome::Refused {
                                code: RefusalCode::EvidenceInvalid,
                                ..
                            }
                        )
                ),
            "cross-domain commit OID must fail closed with EvidenceInvalid"
        );

        // Remove one edge (issue #2) and verify removing it again refuses.
        assert!(matches!(
            admit_issue(
                &node,
                author,
                "unlink-issue2",
                &IssueCommand {
                    number: IssueNumber::FIRST,
                    expected_version: ExpectedVersion::Exactly(v5),
                    action: IssueAction::RemoveCrossReference {
                        target: issue2_target.clone(),
                    },
                },
            ),
            DecisionOutcome::Committed { .. }
        ));
        let v6 = AggregateVersion::try_new(6).unwrap();
        assert!(matches!(
            admit_issue(
                &node,
                author,
                "unlink-missing",
                &IssueCommand {
                    number: IssueNumber::FIRST,
                    expected_version: ExpectedVersion::Exactly(v6),
                    action: IssueAction::RemoveCrossReference {
                        target: issue2_target,
                    },
                },
            ),
            DecisionOutcome::Refused {
                code: RefusalCode::EvidenceStale,
                ..
            }
        ));

        // 3. Derive a real fgit-doc anchor over "Second paragraph with café." in version 1.
        let phrase = "Second paragraph with café.";
        let byte_start = u32::try_from(body.find(phrase).unwrap()).unwrap();
        let byte_end = byte_start + u32::try_from(phrase.len()).unwrap();
        let anchor = node
            .runtime()
            .block_on(node.compute_issue_comment_anchor_in(
                &node.request_context(),
                IssueNumber::FIRST,
                AggregateVersion::FIRST,
                byte_start,
                byte_end,
            ))
            .unwrap();
        assert_eq!(anchor.target_version, AggregateVersion::FIRST);
        assert_eq!(anchor.byte_start, byte_start);
        assert_eq!(anchor.byte_end, byte_end);

        // Refusal: mid-UTF-8 character boundary (inside 'é' in "café") fails closed.
        let cafe_pos = u32::try_from(body.find("café").unwrap()).unwrap();
        assert!(
            node.runtime()
                .block_on(node.compute_issue_comment_anchor_in(
                    &node.request_context(),
                    IssueNumber::FIRST,
                    AggregateVersion::FIRST,
                    cafe_pos,
                    cafe_pos + 4, // splits 2-byte UTF-8 'é'
                ))
                .is_err()
        );

        // Refusal: cross-block span (heading + paragraph) and inter-block separator span
        // must fail closed rather than silently falling back to top-level block 0.
        let cross_block_err = node
            .runtime()
            .block_on(node.compute_issue_comment_anchor_in(
                &node.request_context(),
                IssueNumber::FIRST,
                AggregateVersion::FIRST,
                0,
                byte_end,
            ))
            .unwrap_err();
        assert!(
            cross_block_err.contains("anchor_span_not_within_node"),
            "cross-block span must fail closed without falling back to roots()[0], got: {cross_block_err}"
        );
        let gap_start = u32::try_from(body.find("\n\n").unwrap()).unwrap();
        let gap_err = node
            .runtime()
            .block_on(node.compute_issue_comment_anchor_in(
                &node.request_context(),
                IssueNumber::FIRST,
                AggregateVersion::FIRST,
                gap_start,
                gap_start + 2,
            ))
            .unwrap_err();
        assert!(
            gap_err.contains("anchor_span_not_within_node"),
            "inter-block separator span must fail closed, got: {gap_err}"
        );

        // Refusal at canonical admission: forged anchor targeting a non-body version (v2 = AddCrossReference).
        let bad_target_anchor = IssueCommentAnchor {
            target_version: AggregateVersion::try_new(2).unwrap(),
            byte_start: 0,
            byte_end: 4,
            anchor_id: anchor.anchor_id,
            parse_profile_sha256: anchor.parse_profile_sha256,
        };
        assert!(matches!(
            admit_issue(
                &node,
                reviewer,
                "bad-anchor-version",
                &IssueCommand {
                    number: IssueNumber::FIRST,
                    expected_version: ExpectedVersion::Exactly(v6),
                    action: IssueAction::CommentAnchored {
                        body: "Should fail on non-body target".into(),
                        anchor: bad_target_anchor,
                    },
                },
            ),
            DecisionOutcome::Refused {
                code: RefusalCode::EvidenceStale,
                ..
            }
        ));

        // Commit the valid fgit-doc anchored comment by reviewer (this also makes author's inbox unread!).
        assert!(matches!(
            admit_issue(
                &node,
                reviewer,
                "anchored-comment-1",
                &IssueCommand {
                    number: IssueNumber::FIRST,
                    expected_version: ExpectedVersion::Exactly(v6),
                    action: IssueAction::CommentAnchored {
                        body: "Confirmed anchor over café paragraph.".into(),
                        anchor: anchor.clone(),
                    },
                },
            ),
            DecisionOutcome::Committed { .. }
        ));

        // 4. Notification inbox: read, corrupt SQLite file, explicit rebuild, and verify identical output.
        let author_inbox_session = session(author, "inbox-read");
        let first_inbox = node
            .runtime()
            .block_on(node.read_notification_inbox_for_kind_in(
                &node.request_context(),
                &author_inbox_session,
                NotificationTargetKind::Issue,
                0,
                50,
                None,
                false,
                false,
            ))
            .unwrap();
        assert_eq!(first_inbox.threads.len(), 1);
        assert!(first_inbox.threads[0].unread);
        assert_eq!(
            first_inbox.threads[0].latest_other_version,
            Some(AggregateVersion::try_new(7).unwrap())
        );
        // Reviewer participated via CommentAnchored -> reviewer sees thread #1 too!
        let reviewer_inbox = node
            .runtime()
            .block_on(node.read_notification_inbox_for_kind_in(
                &node.request_context(),
                &session(reviewer, "reviewer-read"),
                NotificationTargetKind::Issue,
                0,
                50,
                None,
                false,
                false,
            ))
            .unwrap();
        assert_eq!(reviewer_inbox.threads.len(), 1);
        assert!(reviewer_inbox.threads[0].unread);
        assert_eq!(reviewer_inbox.threads[0].latest_other_version, Some(v6));

        // Corrupt the disposable SQLModel projection file on disk and rebuild explicitly.
        let proj_path =
            node.notification_inbox_projection_path(author, NotificationTargetKind::Issue);
        assert!(proj_path.exists());
        fs::write(&proj_path, b"corrupted-not-sqlite").unwrap();
        let rebuilt_inbox = node
            .runtime()
            .block_on(node.rebuild_notification_inbox_for_kind_in(
                &node.request_context(),
                &author_inbox_session,
                NotificationTargetKind::Issue,
                0,
                50,
                Some(first_inbox.binding.authority_head),
                false,
                false,
            ))
            .unwrap();
        assert_eq!(
            rebuilt_inbox.sync_outcome,
            Some(InboxSyncOutcome::InstalledGeneration)
        );
        assert_eq!(rebuilt_inbox.binding, first_inbox.binding);
        assert_eq!(rebuilt_inbox.threads.len(), first_inbox.threads.len());
        assert_eq!(
            rebuilt_inbox.threads[0].unread,
            first_inbox.threads[0].unread
        );
        assert_eq!(
            rebuilt_inbox.threads[0].reasons,
            first_inbox.threads[0].reasons
        );
        assert_eq!(
            rebuilt_inbox.threads[0].latest_other_version,
            first_inbox.threads[0].latest_other_version
        );

        // Mark author's thread subscribed, then reopen node from disk and verify full durability.
        let (_tx, pref_terminal) = node
            .runtime()
            .block_on(node.admit_notification_durable_in(
                &node.request_context(),
                &session(author, "pref-sub"),
                &NotificationCommand {
                    target: NotificationTarget::Issue(IssueNumber::FIRST),
                    expected_version: ExpectedVersion::NewStream,
                    action: NotificationAction::SetMode(NotificationMode::Subscribed),
                },
                AdmissionLimits::default(),
            ))
            .unwrap();
        assert!(matches!(
            pref_terminal.outcome,
            DecisionOutcome::Committed { .. }
        ));
        node.shutdown().unwrap();

        let reopened = scratch.reopen_node(format);
        let history = reopened
            .runtime()
            .block_on(reopened.read_issue_history_in(
                &reopened.request_context(),
                IssueNumber::FIRST,
                0,
                50,
                None,
            ))
            .unwrap();
        let snap = history.issue.expect("persisted issue");
        assert_eq!(snap.version.get(), 7);
        assert_eq!(snap.comments, 1);
        assert_eq!(snap.cross_references.len(), 3);
        assert!(
            snap.cross_references
                .iter()
                .any(|edge| edge.target == pr_target && edge.note == "implemented fix")
        );
        assert!(
            snap.cross_references
                .iter()
                .any(|edge| edge.target == disc_target)
        );
        assert!(
            snap.cross_references
                .iter()
                .any(|edge| edge.target == commit_target)
        );
        let last_event = history.events.last().unwrap();
        match &last_event.payload {
            ForgeEventPayload::IssueChangedNative(native) => match &native.action {
                IssueAction::CommentAnchored {
                    body: comment_body,
                    anchor: persisted_anchor,
                } => {
                    assert_eq!(comment_body, "Confirmed anchor over café paragraph.");
                    assert_eq!(persisted_anchor, &anchor);
                }
                other => panic!("expected CommentAnchored, got {other:?}"),
            },
            other => panic!("expected IssueChangedNative, got {other:?}"),
        }
        reopened.shutdown().unwrap();
    }
}
