use super::*;
use crate::{MaterializedAdmission, NodeConfig};
use fgit_authority::IdempotencyKey;
use fgit_forge::event::issue::{IssueAction, IssueEdit, IssueState};
use fgit_forge::{AggregateVersion, ExpectedVersion};
use fgit_types::{
    DecisionOutcome, GitHashAlgorithm, HeadGeneration, PrincipalId, RepositoryId, TenantId,
};
use std::{
    fs,
    future::Future,
    path::PathBuf,
    sync::atomic::{AtomicU64, Ordering},
    task::Poll,
};
static NEXT: AtomicU64 = AtomicU64::new(0);
struct Scratch(PathBuf);
impl Scratch {
    fn new() -> Self {
        let path = std::env::temp_dir().join(format!(
            "fg-issue-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir(&path).unwrap();
        Self(path)
    }
    fn config(&self, format: GitHashAlgorithm) -> NodeConfig {
        NodeConfig::new(
            self.0.join("node"),
            TenantId::from_bytes([0x91; 16]),
            RepositoryId::from_bytes([0x92; 16]),
        )
        .with_object_format(format)
        .with_worker_threads(2)
    }
}
impl Drop for Scratch {
    fn drop(&mut self) {
        fs::remove_dir_all(&self.0).unwrap();
    }
}
fn actor() -> PrincipalId {
    PrincipalId::from_bytes([0x93; 16])
}
fn session(key: &str) -> LoopbackReceiveSession {
    LoopbackReceiveSession::authenticated(
        actor(),
        IdempotencyKey::new(key.as_bytes().to_vec()).unwrap(),
    )
}
fn node(scratch: &Scratch, format: GitHashAlgorithm) -> OneNode {
    let (mut node, _) = OneNode::init(scratch.config(format)).unwrap();
    node.bring_into_service(HeadGeneration::FIRST).unwrap();
    node
}
fn open(number: u64) -> IssueCommand {
    IssueCommand {
        number: IssueNumber::try_new(number).unwrap(),
        expected_version: ExpectedVersion::NewStream,
        action: IssueAction::Open {
            title: format!("Issue {number}"),
            body: "text é\r\nwithout terminal newline".into(),
            labels: vec!["bug".into()],
        },
    }
}
fn change(number: u64, version: u64, action: IssueAction) -> IssueCommand {
    IssueCommand {
        number: IssueNumber::try_new(number).unwrap(),
        expected_version: ExpectedVersion::Exactly(AggregateVersion::try_new(version).unwrap()),
        action,
    }
}
fn apply(
    node: &OneNode,
    command: &IssueCommand,
    key: &str,
) -> Result<(TxId, TerminalOutcome), NodeReceiveTransportRefusal> {
    let request = node.request_context();
    node.runtime().block_on(node.admit_issue_durable_in(
        &request,
        &session(key),
        command,
        AdmissionLimits::default(),
    ))
}
fn accepted(
    result: Result<(TxId, TerminalOutcome), NodeReceiveTransportRefusal>,
) -> (TxId, TerminalOutcome) {
    let result = result.unwrap();
    assert!(
        matches!(result.1.outcome, DecisionOutcome::Committed { .. }),
        "{result:?}"
    );
    result
}
fn snapshot(node: &OneNode) -> MaterializedAdmission {
    let request = node.request_context();
    node.runtime()
        .block_on(node.materialize_admission_in(&request))
        .unwrap()
}
fn history(
    node: &OneNode,
    number: u64,
    after: u64,
    pin: Option<RepositoryAuthorityHeadId>,
) -> Result<issues::IssueHistoryPage, IssueReadRefusal> {
    let request = node.request_context();
    node.runtime().block_on(node.read_issue_history_in(
        &request,
        IssueNumber::try_new(number).unwrap(),
        after,
        2,
        pin,
    ))
}
fn no_code_changes(before: &MaterializedAdmission, after: &MaterializedAdmission) {
    assert_eq!(before.snapshot().refs, after.snapshot().refs);
    assert_eq!(before.snapshot().head_target, after.snapshot().head_target);
    assert_eq!(
        before.basis().body().ref_root,
        after.basis().body().ref_root
    );
    assert_eq!(
        before.basis().body().retention_root,
        after.basis().body().retention_root
    );
    assert_eq!(
        before.basis().body().policy_epoch,
        after.basis().body().policy_epoch
    );
    assert_eq!(
        before.selected_closure().closure(),
        after.selected_closure().closure()
    );
}

#[test]
fn durable_issue_lifecycle_rebuilds_after_reopen_and_keeps_exact_historical_results() {
    for format in [GitHashAlgorithm::Sha1, GitHashAlgorithm::Sha256] {
        let scratch = Scratch::new();
        let node = node(&scratch, format);
        let before = snapshot(&node);
        let command = open(7);
        let original = accepted(apply(&node, &command, "open"));
        let edited = change(
            7,
            1,
            IssueAction::Edit(IssueEdit {
                title: Some("Edited é".into()),
                labels: Some(vec![]),
                ..Default::default()
            }),
        );
        accepted(apply(&node, &edited, "edit"));
        let comment = change(
            7,
            2,
            IssueAction::Comment {
                body: "<script>\r\nnot executable".into(),
            },
        );
        let commented = accepted(apply(&node, &comment, "comment"));
        accepted(apply(&node, &change(7, 3, IssueAction::Close), "close"));
        accepted(apply(&node, &change(7, 4, IssueAction::Reopen), "reopen"));
        let after = snapshot(&node);
        no_code_changes(&before, &after);
        assert_eq!(
            after.snapshot().outbox.len(),
            before.snapshot().outbox.len() + 5
        );
        assert_ne!(
            after.basis().body().forge_position_root,
            before.basis().body().forge_position_root
        );
        assert_eq!(apply(&node, &command, "open").unwrap(), original);
        assert_eq!(apply(&node, &comment, "comment").unwrap(), commented);
        assert_eq!(snapshot(&node).basis(), after.basis());
        let page = history(&node, 7, 0, None).unwrap();
        let issue = page.issue.as_ref().unwrap();
        assert_eq!(issue.state, IssueState::Open);
        assert_eq!(issue.version.get(), 5);
        assert_eq!(issue.comments, 1);
        assert!(issue.labels.is_empty());
        assert_eq!(issue.opened_by, actor());
        assert_eq!(issue.title, "Edited é");
        assert_eq!(issue.body, "text é\r\nwithout terminal newline");
        assert_eq!(page.next_after, Some(2));
        let next = history(&node, 7, 2, Some(page.source_head)).unwrap();
        assert_eq!(
            next.events[0].payload,
            comment.proposed_event(actor()).unwrap().payload
        );
        let final_page = history(&node, 7, 4, Some(page.source_head)).unwrap();
        assert!(final_page.next_after.is_none());
        node.shutdown().unwrap();
        let mut reopened = OneNode::open_existing(scratch.config(format)).unwrap();
        // Historical recovery remains available even before serving resumes.
        assert_eq!(apply(&reopened, &command, "open").unwrap(), original);
        reopened.bring_into_service(HeadGeneration::FIRST).unwrap();
        assert_eq!(history(&reopened, 7, 0, None).unwrap(), page);
        assert_eq!(snapshot(&reopened).basis(), after.basis());
        reopened.shutdown().unwrap();
    }
}

#[test]
fn genuinely_overlapping_issue_edits_publish_one_winner_and_one_stale_decision() {
    for format in [GitHashAlgorithm::Sha1, GitHashAlgorithm::Sha256] {
        let scratch = Scratch::new();
        let node = node(&scratch, format);
        accepted(apply(&node, &open(1), "open"));
        let a = change(
            1,
            1,
            IssueAction::Edit(IssueEdit {
                title: Some("First".into()),
                ..Default::default()
            }),
        );
        let b = change(
            1,
            1,
            IssueAction::Edit(IssueEdit {
                title: Some("Second".into()),
                ..Default::default()
            }),
        );
        let (ra, rb) = (node.request_context(), node.request_context());
        let (sa, sb) = (session("a"), session("b"));
        let mut fa =
            Box::pin(node.admit_issue_durable_in(&ra, &sa, &a, AdmissionLimits::default()));
        let mut fb =
            Box::pin(node.admit_issue_durable_in(&rb, &sb, &b, AdmissionLimits::default()));
        let (mut left, mut right, mut overlap) = (None, None, false);
        let (a_result, b_result) = node.runtime().block_on(std::future::poll_fn(|cx| {
            if left.is_none()
                && let Poll::Ready(value) = fa.as_mut().poll(cx)
            {
                left = Some(value);
            }
            if right.is_none()
                && let Poll::Ready(value) = fb.as_mut().poll(cx)
            {
                right = Some(value);
            }
            overlap |= left.is_none() && right.is_none();
            if left.is_some() && right.is_some() {
                Poll::Ready((
                    left.take().unwrap().unwrap(),
                    right.take().unwrap().unwrap(),
                ))
            } else {
                Poll::Pending
            }
        }));
        drop(fa);
        drop(fb);
        assert!(
            overlap,
            "both real authority operations must be pending together"
        );
        let outcomes = [&a_result.1.outcome, &b_result.1.outcome];
        assert_eq!(
            outcomes
                .iter()
                .filter(|outcome| matches!(outcome, DecisionOutcome::Committed { .. }))
                .count(),
            1
        );
        assert_eq!(
            outcomes
                .iter()
                .filter(|outcome| matches!(
                    outcome,
                    DecisionOutcome::Refused {
                        code: RefusalCode::EvidenceStale,
                        ..
                    }
                ))
                .count(),
            1
        );
        assert_eq!(
            history(&node, 1, 0, None)
                .unwrap()
                .issue
                .unwrap()
                .version
                .get(),
            2
        );
        let settled = snapshot(&node);
        assert_eq!(settled.snapshot().outbox.len(), 2);
        assert_eq!(apply(&node, &a, "a").unwrap(), a_result);
        assert_eq!(apply(&node, &b, "b").unwrap(), b_result);
        assert_eq!(snapshot(&node).basis(), settled.basis());
        node.shutdown().unwrap();
    }
}

#[test]
fn missing_wrong_state_changed_key_and_cancelled_commands_do_not_fabricate_success() {
    let scratch = Scratch::new();
    let mut node = node(&scratch, GitHashAlgorithm::Sha1);
    let absent = change(1, 1, IssueAction::Close);
    let refused = apply(&node, &absent, "missing").unwrap();
    assert!(matches!(
        refused.1.outcome,
        DecisionOutcome::Refused {
            code: RefusalCode::EvidenceStale,
            ..
        }
    ));
    let command = open(1);
    let original = accepted(apply(&node, &command, "open"));
    assert_eq!(apply(&node, &absent, "missing").unwrap(), refused);
    let before = snapshot(&node);
    let request = node.request_context();
    request.authority().cancel();
    assert!(
        node.runtime()
            .block_on(node.admit_issue_durable_in(
                &request,
                &session("cancel"),
                &open(2),
                AdmissionLimits::default()
            ))
            .is_err()
    );
    assert_eq!(snapshot(&node).basis(), before.basis());
    assert!(apply(&node, &open(2), "open").is_err());
    assert_eq!(snapshot(&node).basis(), before.basis());
    let wrong = apply(&node, &change(1, 1, IssueAction::Reopen), "wrong-state").unwrap();
    assert!(matches!(
        wrong.1.outcome,
        DecisionOutcome::Refused {
            code: RefusalCode::ProtectedRefTransitionDenied,
            ..
        }
    ));
    node.push_quota.limit.max_events = 0;
    assert_eq!(apply(&node, &command, "open").unwrap(), original);
    assert_eq!(apply(&node, &absent, "missing").unwrap(), refused);
    assert!(matches!(
        apply(&node, &open(2), "new"),
        Err(NodeReceiveTransportRefusal::QuotaContained { .. })
    ));
    node.shutdown().unwrap();
}

#[test]
fn historical_issue_pages_cross_checkpoints_without_relaxing_cursors() {
    for format in [GitHashAlgorithm::Sha1, GitHashAlgorithm::Sha256] {
        let scratch = Scratch::new();
        let node = node(&scratch, format);
        for number in [10, 2] {
            accepted(apply(&node, &open(number), &format!("open-{number}")));
        }
        let request = node.request_context();
        let before = node
            .runtime()
            .block_on(node.read_issues_in(&request, 0, 100, None))
            .unwrap();
        let cp = node
            .runtime()
            .block_on(node.checkpoint_repository_in(
                &request,
                crate::outcome_checkpoint::RepositoryCheckpointLimits::default(),
            ))
            .unwrap();
        assert!(cp.published);
        assert_eq!(cp.source_head, before.source_head);
        assert_ne!(cp.published_head, cp.source_head);
        accepted(apply(&node, &change(2, 1, IssueAction::Close), "close-2"));
        accepted(apply(&node, &open(3), "open-3"));
        let current = snapshot(&node);
        let page = |after, limit, head| {
            node.runtime()
                .block_on(node.read_issues_at_historical_head_in(&request, after, limit, head))
        };
        let first = page(0, 1, cp.source_head).unwrap();
        assert_eq!(first.source_head, cp.source_head);
        assert_eq!(first.issues[0].number.get(), 2);
        assert_eq!(first.issues[0].state, IssueState::Open);
        assert_eq!(first.next_after, Some(2));
        let last = page(2, 1, cp.source_head).unwrap();
        assert_eq!(last.source_head, cp.source_head);
        assert_eq!(last.issues[0].number.get(), 10);
        assert_eq!(last.next_after, None);
        let activated = page(0, 100, cp.published_head).unwrap();
        assert_eq!(activated.source_head, cp.published_head);
        assert_eq!(activated.issues, before.issues);
        let latest = node
            .runtime()
            .block_on(node.read_issues_in(&request, 0, 100, None))
            .unwrap();
        assert_eq!(latest.issues.len(), 3);
        assert_eq!(latest.issues[0].state, IssueState::Closed);
        assert_eq!(page(0, 100, latest.source_head).unwrap(), latest);
        assert!(matches!(
            node.runtime()
                .block_on(node.read_issues_in(&request, 2, 1, Some(cp.source_head))),
            Err(IssueReadRefusal::SnapshotMoved)
        ));
        for limit in [0, 101] {
            assert!(matches!(
                page(0, limit, cp.source_head),
                Err(IssueReadRefusal::InvalidLimit)
            ));
        }
        request.authority().cancel();
        assert!(page(0, 1, cp.source_head).is_err());
        assert_eq!(snapshot(&node).basis(), current.basis());
        node.shutdown().unwrap();
    }
}

#[test]
fn issue_and_timeline_pagination_are_numeric_snapshot_pinned_and_read_only() {
    let scratch = Scratch::new();
    let node = node(&scratch, GitHashAlgorithm::Sha256);
    for number in [10, 2, 1] {
        accepted(apply(&node, &open(number), &format!("open-{number}")));
    }
    let request = node.request_context();
    let first = node
        .runtime()
        .block_on(node.read_issues_in(&request, 0, 2, None))
        .unwrap();
    assert_eq!(
        first
            .issues
            .iter()
            .map(|issue| issue.number.get())
            .collect::<Vec<_>>(),
        vec![1, 2]
    );
    assert_eq!(first.next_after, Some(2));
    let before = snapshot(&node);
    assert!(matches!(
        node.runtime()
            .block_on(node.read_issues_in(&request, 2, 2, None)),
        Err(IssueReadRefusal::SnapshotRequired)
    ));
    let second = node
        .runtime()
        .block_on(node.read_issues_in(&request, 2, 2, Some(first.source_head)))
        .unwrap();
    assert_eq!(second.issues[0].number.get(), 10);
    assert!(second.next_after.is_none());
    assert!(history(&node, 99, 0, None).unwrap().issue.is_none());
    assert_eq!(snapshot(&node).basis(), before.basis());
    accepted(apply(&node, &change(1, 1, IssueAction::Close), "close"));
    let after = snapshot(&node);
    assert_eq!(
        node.runtime()
            .block_on(node.read_issues_in(&request, 2, 2, Some(first.source_head)))
            .unwrap(),
        second
    );
    let pinned = history(&node, 1, 1, Some(first.source_head)).unwrap();
    assert_eq!(pinned.source_head, first.source_head);
    assert!(pinned.events.is_empty());
    assert_eq!(pinned.issue.unwrap().state, IssueState::Open);
    assert_eq!(
        history(&node, 1, 0, None).unwrap().issue.unwrap().state,
        IssueState::Closed
    );
    assert_eq!(snapshot(&node).basis(), after.basis());
    node.shutdown().unwrap();
}

#[test]
fn durable_assignments_preserve_authority_bounded_sets_pinned_history_and_exact_retries() {
    for format in [GitHashAlgorithm::Sha1, GitHashAlgorithm::Sha256] {
        let scratch = Scratch::new();
        let node = node(&scratch, format);
        let before = snapshot(&node);
        let principal = |seed| PrincipalId::from_bytes([seed; 16]);
        accepted(apply(&node, &open(7), "open-assignment"));
        assert!(
            history(&node, 7, 0, None)
                .unwrap()
                .issue
                .unwrap()
                .assignees
                .is_empty()
        );
        let assign = change(
            7,
            1,
            IssueAction::Assign {
                assignees: vec![principal(1), principal(2)],
            },
        );
        let assigned = accepted(apply(&node, &assign, "assign"));
        let pinned = history(&node, 7, 0, None).unwrap();
        assert_eq!(
            pinned.issue.as_ref().unwrap().assignees,
            vec![principal(1), principal(2)]
        );
        accepted(apply(
            &node,
            &change(
                7,
                2,
                IssueAction::Assign {
                    assignees: vec![principal(2), principal(3)],
                },
            ),
            "assign-more",
        ));
        let unassign = change(
            7,
            3,
            IssueAction::Unassign {
                assignees: vec![principal(2), principal(4)],
            },
        );
        let unassigned = accepted(apply(&node, &unassign, "unassign"));
        let issue = history(&node, 7, 0, None).unwrap().issue.unwrap();
        assert_eq!(issue.assignees, vec![principal(1), principal(3)]);
        assert_eq!(issue.version.get(), 4);
        assert_eq!(issue.last_actor, actor());
        assert_eq!(
            history(&node, 7, 0, Some(pinned.source_head)).unwrap(),
            pinned
        );
        let after = snapshot(&node);
        no_code_changes(&before, &after);
        assert_eq!(apply(&node, &assign, "assign").unwrap(), assigned);
        assert_eq!(apply(&node, &unassign, "unassign").unwrap(), unassigned);
        assert!(
            apply(
                &node,
                &change(
                    7,
                    1,
                    IssueAction::Assign {
                        assignees: vec![principal(9)]
                    }
                ),
                "assign"
            )
            .is_err()
        );
        assert_eq!(snapshot(&node).basis(), after.basis());

        let cancel = node.request_context();
        cancel.authority().cancel();
        let remove = change(
            7,
            4,
            IssueAction::Unassign {
                assignees: vec![principal(3)],
            },
        );
        assert!(
            node.runtime()
                .block_on(node.admit_issue_durable_in(
                    &cancel,
                    &session("cancel-assignment"),
                    &remove,
                    AdmissionLimits::default()
                ))
                .is_err()
        );
        assert_eq!(snapshot(&node).basis(), after.basis());
        let stale = apply(
            &node,
            &change(
                7,
                3,
                IssueAction::Assign {
                    assignees: vec![principal(4)],
                },
            ),
            "stale-assignment",
        )
        .unwrap();
        assert!(matches!(
            stale.1.outcome,
            DecisionOutcome::Refused {
                code: RefusalCode::EvidenceStale,
                ..
            }
        ));
        assert_eq!(history(&node, 7, 0, None).unwrap().issue.unwrap(), issue);

        let full: Vec<_> = (1..=16).map(principal).collect();
        accepted(apply(
            &node,
            &change(
                7,
                4,
                IssueAction::Assign {
                    assignees: full.clone(),
                },
            ),
            "fill-assignees",
        ));
        let overflow = change(
            7,
            5,
            IssueAction::Assign {
                assignees: vec![principal(17)],
            },
        );
        let refused = apply(&node, &overflow, "overflow-assignees").unwrap();
        assert!(matches!(
            refused.1.outcome,
            DecisionOutcome::Refused {
                code: RefusalCode::ResourceBudgetExceeded,
                ..
            }
        ));
        assert_eq!(
            history(&node, 7, 0, None).unwrap().issue.unwrap().assignees,
            full
        );
        accepted(apply(
            &node,
            &change(
                7,
                5,
                IssueAction::Unassign {
                    assignees: vec![principal(1)],
                },
            ),
            "make-room",
        ));
        accepted(apply(
            &node,
            &change(7, 6, overflow.action.clone()),
            "assign-after-room",
        ));
        let final_page = history(&node, 7, 0, None).unwrap();
        assert_eq!(
            final_page.issue.as_ref().unwrap().assignees,
            (2..=17).map(principal).collect::<Vec<_>>()
        );
        no_code_changes(&before, &snapshot(&node));
        node.shutdown().unwrap();

        let mut reopened = OneNode::open_existing(scratch.config(format)).unwrap();
        assert_eq!(apply(&reopened, &assign, "assign").unwrap(), assigned);
        assert_eq!(
            apply(&reopened, &overflow, "overflow-assignees").unwrap(),
            refused
        );
        reopened.bring_into_service(HeadGeneration::FIRST).unwrap();
        assert_eq!(history(&reopened, 7, 0, None).unwrap(), final_page);
        assert_eq!(
            history(&reopened, 7, 0, Some(pinned.source_head)).unwrap(),
            pinned
        );
        reopened.shutdown().unwrap();
    }
}

mod aggregate_cache;
mod append;
mod assignees;
mod labels;
mod locking;
