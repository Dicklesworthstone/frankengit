//! Supplemental remote queue squash regressions: lost responses, immutable
//! refusals, reverse parent-shape confusion and live authorization changes.
#[path = "../queue_preparation_http/support.rs"]
pub mod support;
use support::*;

use fgit_forge::event::protection::{
    ProtectedBranch, ProtectionCommand, RequiredCandidateWorkflowCheck, ReviewProtection,
};
use fgit_forge::{AggregateVersion, ExpectedVersion, PullRequestNumber, QueueNumber};
use fgit_node::OneNode;
use fgit_types::{DecisionOutcome, GitHashAlgorithm, GitOid, RefName};
use std::collections::BTreeMap;
use std::io::Write;
use std::net::Shutdown;

fn terminal_refusal(reply: &Reply, code: &str) {
    refused(reply);
    assert!(
        reply.body.contains(&format!("\"refusal_code\":\"{code}\"")),
        "{}",
        reply.raw
    );
    assert!(reply.body.contains("\"refs_changed\":false"));
}

fn unchanged(node: &OneNode, refs: &BTreeMap<RefName, GitOid>, candidate: &Candidate) {
    let selected = node
        .runtime()
        .block_on(node.materialize_admission())
        .unwrap();
    assert_eq!(&selected.snapshot().refs, refs);
    let queue = node
        .runtime()
        .block_on(node.read_queue_in(
            &node.request_context(),
            &Default::default(),
            QueueNumber::FIRST,
            None,
        ))
        .unwrap()
        .queue
        .unwrap();
    assert_eq!(queue.version.get(), 2);
    assert_eq!(
        queue.deterministic_order(),
        vec![
            PullRequestNumber::FIRST,
            PullRequestNumber::try_new(2).unwrap()
        ]
    );
    assert!(queue.active_batch.is_none());
    assert!(
        node.read_git_object(candidate.binding.commit).is_err(),
        "refused candidate was not staged"
    );
}

fn landed_state(
    node: &OneNode,
    original_refs: &BTreeMap<RefName, GitOid>,
    candidate: &Candidate,
    tree: GitOid,
    parents: usize,
) {
    let selected = node
        .runtime()
        .block_on(node.materialize_admission())
        .unwrap();
    let mut refs = original_refs.clone();
    refs.insert(candidate.data.target_ref.clone(), candidate.binding.commit);
    assert_eq!(
        selected.snapshot().refs,
        refs,
        "only the target branch moves"
    );
    let commit = node.read_git_object(candidate.binding.commit).unwrap();
    let body = std::str::from_utf8(commit.payload()).unwrap();
    assert!(body.starts_with(&format!(
        "tree {tree}\nparent {}\n",
        candidate.data.target_tip
    )));
    assert_eq!(
        body.lines()
            .filter(|line| line.starts_with("parent "))
            .count(),
        parents
    );
    if parents == 1 {
        assert!(
            !body
                .lines()
                .any(|line| line == format!("parent {}", candidate.data.source_tip))
        );
    }
    let queue = node
        .runtime()
        .block_on(node.read_queue_in(
            &node.request_context(),
            &Default::default(),
            QueueNumber::FIRST,
            None,
        ))
        .unwrap()
        .queue
        .unwrap();
    assert_eq!(queue.version.get(), 4);
    assert_eq!(
        queue.deterministic_order(),
        vec![PullRequestNumber::try_new(2).unwrap()]
    );
    assert!(queue.active_batch.is_none());
}

#[test]
fn remote_squash_recovers_a_lost_response_and_preserves_the_pre_review_refusal() {
    for format in [GitHashAlgorithm::Sha1, GitHashAlgorithm::Sha256] {
        let mut f = QueueFixture::new(format, true, true, true);
        let before = generation(f.node());
        let refs = f
            .node()
            .runtime()
            .block_on(f.node().materialize_admission())
            .unwrap()
            .snapshot()
            .refs
            .clone();
        let tree = f.expected_tree();
        let form = f.form(MESSAGE) + "&method=squash&profile=compact-path-merge-v1";
        let server = f.start(1, true);
        let first = queue_prepare(&server.client, &form, false);
        let (candidate, metadata) = extract(&first, f.data.clone());
        let (path, command) = landing_for_method(&metadata, "squash");
        let _ = server.finish();
        f.reopen();
        assert_eq!(generation(f.node()), before);
        unchanged(f.node(), &refs, &candidate);

        let server = f.start(1, true);
        let denied = land(
            &server.client,
            &path,
            "missing-squash-review",
            &command,
            Some(&candidate.bundle),
            false,
        );
        terminal_refusal(&denied, "EvidenceMissing");
        let _ = server.finish();
        f.reopen();
        unchanged(f.node(), &refs, &candidate);

        let server = f.start(3, true);
        accepted(&send(
            &server.client,
            "reviews/approve",
            'b',
            "review-exact-squash",
            &review_form(&candidate, 0),
            Some(&candidate.bundle),
            true,
        ));
        assert_eq!(
            land(
                &server.client,
                &path,
                "missing-squash-review",
                &command,
                None,
                true
            ),
            denied
        );
        // Losing the response cannot be interpreted as rollback. Complete and
        // close this server before recovery; a parallel second request must not
        // race the original publication while offering no candidate bytes.
        let mut lost = connection(&server.client);
        lost.write_all(&land_wire(
            &server.client,
            &path,
            "lost-squash-landing",
            &command,
            Some(&candidate.bundle),
            false,
        ))
        .unwrap();
        lost.shutdown(Shutdown::Write).unwrap();
        drop(lost);
        assert_eq!(server.finish().accepted_sessions(), 3);
        f.reopen();
        assert_eq!(
            generation(f.node()),
            before + 3,
            "one refusal, one review, one landing"
        );
        landed_state(f.node(), &refs, &candidate, tree, 1);

        let server = f.start(3, true);
        let published = land(
            &server.client,
            &path,
            "lost-squash-landing",
            &command,
            None,
            false,
        );
        accepted(&published);
        assert!(
            published
                .body
                .contains("\"name\":\"land-squash\",\"method\":\"squash\"")
        );
        assert!(published.body.contains("\"refs_changed\":true"));
        let outcome = lookup(&server.client, 'c', "lost-squash-landing");
        status(&outcome, 200);
        assert!(outcome.body.contains("committed"));
        let publication = document(published.body.as_bytes());
        assert!(outcome.body.contains(text_field(&publication, "tx_id")));
        assert_eq!(
            land(
                &server.client,
                &path,
                "missing-squash-review",
                &command,
                None,
                true
            ),
            denied
        );
        assert_eq!(server.finish().accepted_sessions(), 3);
        f.reopen();
        assert_eq!(
            generation(f.node()),
            before + 3,
            "recovery creates no new decision"
        );
    }
}

#[test]
fn two_parent_artifact_cannot_change_a_squash_key_after_restart() {
    for format in [GitHashAlgorithm::Sha1, GitHashAlgorithm::Sha256] {
        let mut f = QueueFixture::new(format, false, true, true);
        let before = generation(f.node());
        let refs = f
            .node()
            .runtime()
            .block_on(f.node().materialize_admission())
            .unwrap()
            .snapshot()
            .refs
            .clone();
        let tree = f.expected_tree();
        let form = f.form(MESSAGE) + "&method=merge-commit";
        let server = f.start(2, true);
        let (candidate, metadata) =
            extract(&queue_prepare(&server.client, &form, true), f.data.clone());
        let (right, command) = landing_for_method(&metadata, "merge-commit");
        let wrong = "/api/v1/queues/1/land-squash";
        let denied = land(
            &server.client,
            wrong,
            "wrong-parent-style",
            &command,
            Some(&candidate.bundle),
            false,
        );
        terminal_refusal(&denied, "EvidenceInvalid");
        let _ = server.finish();
        f.reopen();
        assert_eq!(generation(f.node()), before + 1);
        unchanged(f.node(), &refs, &candidate);

        let server = f.start(3, true);
        assert_eq!(
            land(
                &server.client,
                wrong,
                "wrong-parent-style",
                &command,
                None,
                true
            ),
            denied
        );
        let changed = land(
            &server.client,
            &right,
            "wrong-parent-style",
            &command,
            Some(&candidate.bundle),
            false,
        );
        status(&changed, 409);
        assert!(changed.body.contains("idempotency_key_reuse"));
        accepted(&land(
            &server.client,
            &right,
            "right-parent-style",
            &command,
            Some(&candidate.bundle),
            true,
        ));
        let _ = server.finish();
        f.reopen();
        assert_eq!(generation(f.node()), before + 2);
        landed_state(f.node(), &refs, &candidate, tree, 2);
    }
}

fn withheld_landing(client: &Endpoint, token: char) -> Reply {
    exchange(
        client,
        &request(
            client,
            "POST",
            "/api/v1/queues/1/land-squash",
            token,
            "Content-Type: multipart/form-data; boundary=queue-http-preparation\r\nContent-Length: 60000\r\nExpect: 100-continue\r\nIdempotency-Key: unaccepted-squash\r\n",
            &[],
        ),
        false,
    )
}

#[test]
fn squash_landing_preserves_independent_grants_and_target_ref_ceilings_before_sealing() {
    for format in [GitHashAlgorithm::Sha1, GitHashAlgorithm::Sha256] {
        let mut f = QueueFixture::new(format, false, true, false);
        let before = generation(f.node());
        let refs = f
            .node()
            .runtime()
            .block_on(f.node().materialize_admission())
            .unwrap()
            .snapshot()
            .refs
            .clone();
        let tree = f.expected_tree();
        let form = f.form(MESSAGE) + "&method=squash";
        let server = f.start(2, true);
        let (candidate, metadata) =
            extract(&queue_prepare(&server.client, &form, false), f.data.clone());
        let (path, command) = landing_for_method(&metadata, "squash");
        let disabled = withheld_landing(&server.client, 'c');
        status(&disabled, 403);
        assert!(!disabled.raw.contains("100 Continue"));
        let _ = server.finish();
        f.reopen();
        assert_eq!(generation(f.node()), before);
        unchanged(f.node(), &refs, &candidate);

        f.native.config = f.native.config.clone().with_http_queue_landings();
        f.reopen();
        let original = std::fs::read_to_string(&f.credentials).unwrap();
        let target = format!("exact:{}", hex(f.data.target_ref.as_bytes()));
        assert_eq!(original.matches(&target).count(), 1);
        replace(&f.credentials, &original.replace(&target, "none"));
        let server = f.start(6, true);
        let denied = land(
            &server.client,
            &path,
            "scope-reusable-squash",
            &command,
            Some(&candidate.bundle),
            false,
        );
        status(&denied, 403);
        assert!(denied.body.contains("ref_write_scope_denied"));
        let absent = lookup(&server.client, 'c', "scope-reusable-squash");
        status(&absent, 200);
        assert!(absent.body.contains("key_not_observed"));
        replace(
            &f.credentials,
            &original.replace(
                &target,
                &format!("exact:{}", hex(f.data.source_ref.as_bytes())),
            ),
        );
        status(
            &land(
                &server.client,
                &path,
                "scope-reusable-squash",
                &command,
                Some(&candidate.bundle),
                true,
            ),
            403,
        );
        replace(&f.credentials, &original);
        let published = land(
            &server.client,
            &path,
            "scope-reusable-squash",
            &command,
            Some(&candidate.bundle),
            true,
        );
        accepted(&published);
        replace(&f.credentials, &original.replace(&target, "none"));
        status(
            &land(
                &server.client,
                &path,
                "scope-reusable-squash",
                &command,
                None,
                false,
            ),
            403,
        );
        let outcome = lookup(&server.client, 'c', "scope-reusable-squash");
        status(&outcome, 200);
        assert!(outcome.body.contains("committed"));
        assert_eq!(server.finish().accepted_sessions(), 6);
        f.reopen();
        assert_eq!(
            generation(f.node()),
            before + 1,
            "authorization failures consumed no key or decision"
        );
        landed_state(f.node(), &refs, &candidate, tree, 1);
    }
}

fn required_check(f: &mut QueueFixture, enabled: bool) {
    let command = ProtectionCommand {
        expected_version: if enabled {
            ExpectedVersion::NewStream
        } else {
            ExpectedVersion::Exactly(AggregateVersion::FIRST)
        },
        expected_epoch: f.epoch,
        protection: ReviewProtection {
            administrators: vec![ADMIN],
            ref_policy: None,
            branches: vec![ProtectedBranch {
                name: f.data.target_ref.clone(),
                reviewers: Vec::new(),
                required_approvals: 0,
                path_reviews: Vec::new(),
                required_checks: Vec::new(),
                required_candidate_checks: if enabled {
                    vec![RequiredCandidateWorkflowCheck {
                        publisher: ADMIN,
                        graph_root: [0x84; 32],
                        job: "test".into(),
                    }]
                } else {
                    Vec::new()
                },
                require_merge_queue: true,
                allowed_merge_methods: Default::default(),
                approval_survival: Default::default(),
                require_authenticated_reviewers: false,
            }],
        },
    };
    let key = if enabled {
        "squash-require-candidate-check"
    } else {
        "squash-remove-candidate-check"
    };
    let (_, outcome) = f
        .node()
        .runtime()
        .block_on(f.node().admit_review_protection_durable_in(
            &f.node().request_context(),
            &session(ADMIN, key),
            &command,
            Default::default(),
        ))
        .unwrap();
    assert!(matches!(outcome.outcome, DecisionOutcome::Committed { .. }));
    f.epoch = f.epoch.next().unwrap();
}

#[test]
fn squash_required_candidate_checks_refuse_and_a_new_policy_cannot_rewrite_the_old_outcome() {
    let mut f = QueueFixture::new(GitHashAlgorithm::Sha256, false, true, true);
    required_check(&mut f, true);
    let refs = f
        .node()
        .runtime()
        .block_on(f.node().materialize_admission())
        .unwrap()
        .snapshot()
        .refs
        .clone();
    let tree = f.expected_tree();
    let original_form = f.form(MESSAGE) + "&method=squash";
    let server = f.start(2, true);
    let (candidate, metadata) = extract(
        &queue_prepare(&server.client, &original_form, false),
        f.data.clone(),
    );
    let (path, old_command) = landing_for_method(&metadata, "squash");
    let denied = land(
        &server.client,
        &path,
        "missing-squash-check",
        &old_command,
        Some(&candidate.bundle),
        true,
    );
    terminal_refusal(&denied, "ProtectedRefTransitionDenied");
    let _ = server.finish();
    f.reopen();
    unchanged(f.node(), &refs, &candidate);
    required_check(&mut f, false);
    let new_form = f.form(MESSAGE) + "&method=squash";
    let server = f.start(3, true);
    assert_eq!(
        land(
            &server.client,
            &path,
            "missing-squash-check",
            &old_command,
            None,
            false
        ),
        denied
    );
    let (reprepared, metadata) = extract(
        &queue_prepare(&server.client, &new_form, true),
        f.data.clone(),
    );
    let (path, command) = landing_for_method(&metadata, "squash");
    assert_eq!(
        reprepared.binding, candidate.binding,
        "policy movement does not replace source bytes"
    );
    assert_ne!(
        command, old_command,
        "the new request explicitly binds the current policy"
    );
    accepted(&land(
        &server.client,
        &path,
        "squash-under-new-policy",
        &command,
        Some(&reprepared.bundle),
        false,
    ));
    let _ = server.finish();
    f.reopen();
    landed_state(f.node(), &refs, &candidate, tree, 1);
}
