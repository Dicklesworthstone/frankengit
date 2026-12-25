#![forbid(unsafe_code)]
//! Actual TCP requests, native candidate bundles and embedded authority. Review
//! snapshots cannot bypass current votes or canonical mandatory protection.
#[path = "review_merge_http/dismissal.rs"]
mod dismissal;
#[path = "review_merge_http/support.rs"]
pub mod support;
use support::*;

use fgit_authority::{IdempotencyKey, OutcomeLookup};
use fgit_forge::event::protection::{ProtectedBranch, ProtectionCommand, ReviewProtection};
use fgit_forge::event::pull_request::{PullRequestAction, PullRequestCommand};
use fgit_forge::{ExpectedVersion, PullRequestNumber};
use fgit_node::LoopbackReceiveSession;
use fgit_types::{DecisionOutcome, GitHashAlgorithm};
use std::io::{Read, Write};

#[test]
fn withdrawal_blocks_merge_despite_retained_approval_then_renewal_publishes_once() {
    for format in [GitHashAlgorithm::Sha1, GitHashAlgorithm::Sha256] {
        let root = Scratch::new();
        let config = root.config(format);
        let (node, candidate) = prepared(&root, format);
        let before = generation(&node);
        let outbox = node
            .runtime()
            .block_on(node.materialize_admission())
            .unwrap()
            .snapshot()
            .outbox
            .len();
        let path = root.0.join("credentials");
        let _ = configure(&node, &path);
        let server = Server::start(node, &path, 4, true, false);
        open(&server.client, &candidate); // 1
        let original = send(
            &server.client,
            "reviews/approve",
            'b',
            "approve",
            &review_form(&candidate, 0),
            Some(&candidate.bundle),
            false,
        ); // 2
        accepted(&original);
        assert!(
            original
                .body
                .contains("\"type\":\"candidate_review_publication\"")
        );
        assert!(original.body.contains(&REVIEWER.to_string()));
        // Terminal retries need the same semantics, not another candidate upload.
        assert_eq!(
            send(
                &server.client,
                "reviews/approve",
                'b',
                "approve",
                &review_form(&candidate, 0),
                None,
                false
            ),
            original
        ); // 3
        let first = get(&server.client, "/api/v1/pulls/1/reviews?limit=1", 'b'); // 4
        status(&first, 200);
        assert!(first.body.contains("\"decision\":\"approve\""));
        assert!(first.body.contains("\"freshness\":\"current\""));
        assert!(first.body.contains("\"merge_authorized\":false"));
        let pin = token(&first);
        assert_eq!(server.finish().accepted_sessions(), 4);
        let node = reopen(&config);
        assert_eq!(generation(&node), before + 2);
        assert!(
            node.read_git_object(candidate.binding.commit).is_err(),
            "review does not import the candidate"
        );
        assert_eq!(
            node.runtime()
                .block_on(node.materialize_admission())
                .unwrap()
                .snapshot()
                .refs[&candidate.data.target_ref],
            candidate.data.target_tip
        );
        let server = Server::start(node, &path, 11, true, true);
        accepted(&send(
            &server.client,
            "reviews/withdraw",
            'b',
            "withdraw",
            &review_form(&candidate, 1),
            None,
            false,
        )); // 1
        let retained_route = format!("/api/v1/pulls/1/reviews?limit=1&expected_head={pin}");
        assert_eq!(get(&server.client, &retained_route, 'b'), first); // 2
        let merge = merge_form(&candidate, &[REVIEWER]);
        let blocked = send(
            &server.client,
            "merge",
            'c',
            "withdrawn-merge",
            &merge,
            Some(&candidate.bundle),
            false,
        ); // 3
        refused(&blocked);
        assert_eq!(
            send(
                &server.client,
                "merge",
                'c',
                "withdrawn-merge",
                &merge,
                None,
                false
            ),
            blocked
        ); // 4
        accepted(&send(
            &server.client,
            "reviews/approve",
            'b',
            "renew",
            &review_form(&candidate, 2),
            Some(&candidate.bundle),
            true,
        )); // 5
        let published = send(
            &server.client,
            "merge",
            'c',
            "accepted-merge",
            &merge,
            Some(&candidate.bundle),
            true,
        ); // 6
        accepted(&published);
        assert!(
            published
                .body
                .contains("\"type\":\"reviewed_merge_publication\"")
        );
        assert_eq!(
            send(
                &server.client,
                "merge",
                'c',
                "accepted-merge",
                &merge,
                None,
                false
            ),
            published
        ); // 7
        let pr = get(&server.client, "/api/v1/pulls/1", 'a'); // 8
        status(&pr, 200);
        assert!(pr.body.contains("\"version\":2,\"state\":\"merged\""));
        assert!(pr.body.contains(&candidate.binding.commit.to_string()));
        let current = get(&server.client, "/api/v1/pulls/1/reviews", 'b'); // 9
        status(&current, 200);
        assert!(
            current
                .body
                .contains("\"freshness\":\"pull_request_closed\"")
        );
        assert_eq!(get(&server.client, &retained_route, 'b'), first); // 10
        let recovery = lookup(&server.client, 'c', "accepted-merge"); // 11
        status(&recovery, 200);
        assert!(recovery.body.contains("\"state\":\"committed\""));
        assert_eq!(server.finish().accepted_sessions(), 11);
        let node = reopen(&config);
        assert_eq!(
            generation(&node),
            before + 6,
            "PR, three review transitions, refused merge, committed merge only"
        );
        let selected = node
            .runtime()
            .block_on(node.materialize_admission())
            .unwrap();
        assert_eq!(
            selected.snapshot().refs[&candidate.data.target_ref],
            candidate.binding.commit
        );
        assert_eq!(
            selected.snapshot().refs[&candidate.data.source_ref],
            candidate.data.source_tip
        );
        assert_eq!(selected.snapshot().outbox.len(), outbox + 5);
        assert!(node.read_git_object(candidate.binding.commit).is_ok());
        node.shutdown().unwrap();
    }
}

fn withheld(endpoint: &Endpoint, action: &str, token: char) -> Reply {
    let bytes = request(
        endpoint,
        "POST",
        &format!("/api/v1/pulls/1/{action}"),
        token,
        "Content-Type: multipart/form-data; boundary=review-boundary\r\nContent-Length: 1024\r\nIdempotency-Key: withheld\r\nExpect: 100-continue\r\n",
        &[],
    );
    let reply = exchange(endpoint, &bytes, false);
    assert!(!reply.raw.contains("100 Continue"));
    reply
}

#[test]
fn deployment_scope_and_complete_binary_envelopes_precede_review_admission() {
    let root = Scratch::new();
    let config = root.config(GitHashAlgorithm::Sha256);
    let (node, candidate) = prepared(&root, GitHashAlgorithm::Sha256);
    let before = generation(&node);
    let path = root.0.join("credentials");
    let _ = configure(&node, &path);
    let disabled = Server::start(node, &path, 3, false, false);
    status(&get(&disabled.client, "/api/v1/pulls/1/reviews", 'f'), 403);
    status(&withheld(&disabled.client, "reviews/approve", 'b'), 403);
    status(&withheld(&disabled.client, "merge", 'c'), 403);
    assert_eq!(disabled.finish().refused_sessions(), 3);
    let node = reopen(&config);
    assert_eq!(generation(&node), before);
    let server = Server::start(node, &path, 13, true, false);
    open(&server.client, &candidate); // 1
    status(&get(&server.client, "/api/v1/pulls/1/reviews", 'd'), 403); // 2: all old grants confer no review authority.
    status(&withheld(&server.client, "reviews/approve", 'f'), 403); // 3: read is not vote.
    status(&withheld(&server.client, "merge", 'b'), 403); // 4: vote is not code publication.
    status(&withheld(&server.client, "reviews/approve", 'c'), 403); // 5: publication is not vote.
    status(&get(&server.client, "/api/v1/pulls/1/reviews", 'c'), 403); // 6: publication is not review read.
    let form = review_form(&candidate, 0);
    let mut malformed = mutation_bytes(
        &server.client,
        "reviews/approve",
        'b',
        "bad-part",
        &form,
        Some(&candidate.bundle),
        false,
    );
    let index = malformed
        .windows(b"name=\"command\"".len())
        .position(|v| v == b"name=\"command\"")
        .unwrap();
    malformed[index + 6] = b'x'; // Unknown part, same Content-Length and otherwise complete framing.
    status(&exchange(&server.client, &malformed, true), 400); // 7
    let mut truncated = mutation_bytes(
        &server.client,
        "reviews/approve",
        'b',
        "truncated",
        &form,
        Some(&candidate.bundle),
        false,
    );
    truncated.pop();
    status(&exchange(&server.client, &truncated, true), 400); // 8
    status(
        &send(
            &server.client,
            "reviews/approve",
            'b',
            "identity-in-form",
            &(form.clone() + "&reviewer=admin"),
            Some(&candidate.bundle),
            false,
        ),
        400,
    ); // 9
    let missing = send(
        &server.client,
        "reviews/approve",
        'b',
        "missing-bundle",
        &form,
        None,
        false,
    ); // 10
    status(&missing, 503);
    assert!(missing.body.contains("\"outcome_unknown\":true"));
    accepted(&send(
        &server.client,
        "reviews/approve",
        'e',
        "actual-review",
        &form,
        Some(&candidate.bundle),
        true,
    )); // 11
    status(&get(&server.client, "/api/v1/pulls/1/reviews", 'e'), 403); // 12: write does not imply read.
    let page = get(&server.client, "/api/v1/pulls/1/reviews", 'b'); // 13
    status(&page, 200);
    assert!(page.body.contains(&SECOND.to_string()));
    assert!(!page.body.contains(&format!("\"reviewer\":\"{REVIEWER}\"")));
    assert_eq!(server.finish().accepted_sessions(), 13);
    let node = reopen(&config);
    assert_eq!(
        generation(&node),
        before + 2,
        "only the PR and actually validated vote publish"
    );
    assert!(node.read_git_object(candidate.binding.commit).is_err());
    node.shutdown().unwrap();
}

#[test]
fn a_lost_merge_reply_is_recovered_after_restart_and_write_revocation_without_a_bundle() {
    for format in [GitHashAlgorithm::Sha1, GitHashAlgorithm::Sha256] {
        let root = Scratch::new();
        let config = root.config(format);
        let (node, candidate) = prepared(&root, format);
        let before = generation(&node);
        let path = root.0.join("credentials");
        let header = configure(&node, &path);
        let server = Server::start(node, &path, 3, true, false);
        open(&server.client, &candidate);
        accepted(&send(
            &server.client,
            "reviews/approve",
            'b',
            "vote-before-loss",
            &review_form(&candidate, 0),
            Some(&candidate.bundle),
            false,
        ));
        let bytes = mutation_bytes(
            &server.client,
            "merge",
            'c',
            "lost-merge-reply",
            &merge_form(&candidate, &[REVIEWER]),
            Some(&candidate.bundle),
            false,
        );
        let mut socket = connection(&server.client);
        socket.write_all(&bytes).unwrap();
        let mut first = [0; 1];
        socket.read_exact(&mut first).unwrap();
        assert_eq!(first, [b'H']); // No JSON outcome or transaction ID was learned.
        drop(socket);
        let _ = server.finish();
        let node = reopen(&config);
        let session = LoopbackReceiveSession::authenticated(
            MERGER,
            IdempotencyKey::new(b"lost-merge-reply".to_vec()).unwrap(),
        );
        let known = node
            .runtime()
            .block_on(node.recover_transaction_in(&node.request_context(), &session))
            .unwrap();
        let fgit_authority::key_recovery::RequestRecovery::Recovered(known) = known else {
            panic!("real merge seal");
        };
        let OutcomeLookup::Decided(terminal) = known.outcome() else {
            panic!("real merge outcome");
        };
        assert!(matches!(
            terminal.outcome,
            DecisionOutcome::Committed { .. }
        ));
        replace(&path, &(header + &row('f', MERGER, "outcomes-read")));
        let server = Server::start(node, &path, 4, false, true);
        let recovered = lookup(&server.client, 'f', "lost-merge-reply"); // 1
        status(&recovered, 200);
        assert!(
            recovered
                .body
                .contains(&format!("\"tx_id\":\"{}\"", known.tx_id()))
        );
        assert!(recovered.body.contains("\"state\":\"committed\""));
        assert!(recovered.body.contains("\"request_reexecuted\":false"));
        assert_eq!(lookup(&server.client, 'f', "lost-merge-reply"), recovered); // 2
        status(&get(&server.client, "/api/v1/pulls/1/reviews", 'f'), 403); // 3
        status(&lookup(&server.client, 'c', "lost-merge-reply"), 401); // 4
        let _ = server.finish();
        let node = reopen(&config);
        assert_eq!(
            generation(&node),
            before + 3,
            "open, approve, merge; recovery publishes nothing"
        );
        assert_eq!(
            node.runtime()
                .block_on(node.materialize_admission())
                .unwrap()
                .snapshot()
                .refs[&candidate.data.target_ref],
            candidate.binding.commit
        );
        node.shutdown().unwrap();
    }
}

#[test]
fn a_merge_grant_and_weaker_requested_reviewer_list_cannot_bypass_mandatory_protection() {
    for format in [GitHashAlgorithm::Sha1, GitHashAlgorithm::Sha256] {
        let root = Scratch::new();
        let config = root.config(format);
        let (node, mut candidate) = prepared(&root, format);
        let session = LoopbackReceiveSession::authenticated(
            OWNER,
            IdempotencyKey::new(b"local-open".to_vec()).unwrap(),
        );
        let opening = PullRequestCommand {
            number: PullRequestNumber::FIRST,
            expected_version: ExpectedVersion::NewStream,
            action: PullRequestAction::Open,
            data: candidate.data.clone(),
        };
        let (_, result) = node
            .runtime()
            .block_on(node.admit_pull_request_durable_in(
                &node.request_context(),
                &session,
                &opening,
                Default::default(),
            ))
            .unwrap();
        assert!(matches!(result.outcome, DecisionOutcome::Committed { .. }));
        let policy = ProtectionCommand {
            expected_version: ExpectedVersion::NewStream,
            expected_epoch: candidate.epoch,
            protection: ReviewProtection {
                // Both review-owner and admission review-gate projections
                // must retain the HTTP credential fact through native merge.
                ref_policy: Some(fgit_forge::event::protection::compile_ref_policy(
                    "policy authentication { rule credential { when actor.authentication >= single_factor then allow } default deny \"credential authentication required\" }",
                ).unwrap()),
                administrators: vec![OWNER],
                branches: vec![ProtectedBranch {
                    path_reviews: Vec::new(),
                    required_candidate_checks: Vec::new(),
                    require_merge_queue: false,
                    required_approvals: 2,
                    required_checks: Vec::new(),
                    name: candidate.data.target_ref.clone(),
                    reviewers: vec![REVIEWER, SECOND],
                    allowed_merge_methods: Default::default(),
                    approval_survival: Default::default(),
                    require_authenticated_reviewers: false,
                }],
            },
        };
        let session = LoopbackReceiveSession::authenticated(
            OWNER,
            IdempotencyKey::new(b"install-mandatory".to_vec()).unwrap(),
        );
        let (_, result) = node
            .runtime()
            .block_on(node.admit_review_protection_durable_in(
                &node.request_context(),
                &session,
                &policy,
                Default::default(),
            ))
            .unwrap();
        assert!(matches!(result.outcome, DecisionOutcome::Committed { .. }));
        candidate.epoch = node
            .runtime()
            .block_on(node.read_review_protection_in(&node.request_context()))
            .unwrap()
            .policy_epoch;
        let before = generation(&node);
        let path = root.0.join("credentials");
        let _ = configure(&node, &path);
        let server = Server::start(node, &path, 6, true, false);
        accepted(&send(
            &server.client,
            "reviews/approve",
            'b',
            "first-required",
            &review_form(&candidate, 0),
            Some(&candidate.bundle),
            false,
        )); // 1
        let weaker = merge_form(&candidate, &[REVIEWER]);
        let blocked = send(
            &server.client,
            "merge",
            'c',
            "weaker-requirements",
            &weaker,
            Some(&candidate.bundle),
            true,
        ); // 2
        refused(&blocked);
        accepted(&send(
            &server.client,
            "reviews/approve",
            'e',
            "second-required",
            &review_form(&candidate, 0),
            Some(&candidate.bundle),
            true,
        )); // 3
        assert_eq!(
            send(
                &server.client,
                "merge",
                'c',
                "weaker-requirements",
                &weaker,
                None,
                false
            ),
            blocked
        ); // 4
        accepted(&send(
            &server.client,
            "merge",
            'c',
            "all-mandates-satisfied",
            &weaker,
            Some(&candidate.bundle),
            false,
        )); // 5
        let pr = get(&server.client, "/api/v1/pulls/1", 'a'); // 6
        status(&pr, 200);
        assert!(pr.body.contains("\"state\":\"merged\""));
        let _ = server.finish();
        let node = reopen(&config);
        assert_eq!(
            generation(&node),
            before + 4,
            "two votes, one canonical refusal, one merge"
        );
        assert_eq!(
            node.runtime()
                .block_on(node.materialize_admission())
                .unwrap()
                .snapshot()
                .refs[&candidate.data.target_ref],
            candidate.binding.commit
        );
        node.shutdown().unwrap();
    }
}

#[test]
fn solo_maintainer_merges_unprotected_branch_with_merge_squash_and_rebase_and_recovers_after_later_rule()
 {
    use fgit_forge::event::review::{CandidateBinding, ReviewSubject};
    use fgit_forge::preparation::rebase::{EmptyCommitPolicy, RebaseCommitter, RebasePreparation};
    use fgit_forge::preparation::{
        MergeCommitStyle, MergeMetadata, MergePreparation, MergeProfile,
    };
    use fgit_wire::visibility::RefVisibility;

    for format in [GitHashAlgorithm::Sha1, GitHashAlgorithm::Sha256] {
        // 1. Merge-commit + lost-reply retry after a branch rule is added meanwhile (AC 1 & AC 7).
        {
            let root = Scratch::new();
            let config = root.config(format);
            let (node, candidate) = prepared(&root, format);
            let path = root.0.join("credentials");
            let head = grants(&node, &path);
            replace(
                &path,
                &(head
                    + &row(
                        'a',
                        OWNER,
                        "outcomes-read,pulls-read,pulls-write,merges-write",
                    )),
            );
            let server = Server::start(node, &path, 3, true, false);
            open(&server.client, &candidate); // 1
            let pr_before = get(&server.client, "/api/v1/pulls/1", 'a'); // 2
            status(&pr_before, 200);
            assert!(
                pr_before
                    .body
                    .contains("\"merge_review_policy\":{\"policy_epoch\":1")
                    && pr_before.body.contains("\"review_required\":false")
                    && pr_before.body.contains("no review required by policy alg:"),
                "GET /pulls/1 must show unprotected merge_review_policy before button press: {}",
                pr_before.body
            );
            // Solo account omits `required_reviewer` completely -> merge commit succeeds!
            let solo_form = merge_form(&candidate, &[]);
            let merged = send(
                &server.client,
                "merge",
                'a',
                "solo-merge-commit",
                &solo_form,
                Some(&candidate.bundle),
                false,
            ); // 3
            accepted(&merged);
            assert!(merged.body.contains("\"required_reviewers\":[]"));
            assert!(merged.body.contains("\"method\":\"merge-commit\""));
            assert!(merged.body.contains("no review required by policy alg:"));
            let _ = server.finish();

            // AC 7: Now add a branch rule advancing policy_epoch 1 -> 2, then retry
            // the exact lost-reply merge request with the same key -> returns the
            // FIRST committed decision!
            let node = reopen(&config);
            let prot_cmd = ProtectionCommand {
                expected_version: ExpectedVersion::NewStream,
                expected_epoch: candidate.epoch,
                protection: ReviewProtection {
                    ref_policy: None,
                    administrators: vec![OWNER],
                    branches: vec![ProtectedBranch {
                        path_reviews: Vec::new(),
                        required_candidate_checks: Vec::new(),
                        require_merge_queue: false,
                        required_approvals: 1,
                        required_checks: Vec::new(),
                        name: candidate.data.target_ref.clone(),
                        reviewers: vec![REVIEWER],
                        allowed_merge_methods: Default::default(),
                        approval_survival: Default::default(),
                        require_authenticated_reviewers: false,
                    }],
                },
            };
            let prot_session = LoopbackReceiveSession::authenticated(
                OWNER,
                IdempotencyKey::new(b"add-rule-after-solo-merge".to_vec()).unwrap(),
            );
            let (_, prot_out) = node
                .runtime()
                .block_on(node.admit_review_protection_durable_in(
                    &node.request_context(),
                    &prot_session,
                    &prot_cmd,
                    Default::default(),
                ))
                .unwrap();
            assert!(matches!(
                prot_out.outcome,
                DecisionOutcome::Committed { .. }
            ));

            let server = Server::start(node, &path, 1, true, false);
            let retry = send(
                &server.client,
                "merge",
                'a',
                "solo-merge-commit",
                &solo_form,
                None,
                false,
            ); // 1
            assert_eq!(
                retry, merged,
                "retry after lost reply must return first committed decision even after rule added"
            );
            let _ = server.finish();
        }

        // 2. Solo squash merge on unprotected branch (AC 1).
        {
            let root = Scratch::new();
            let config = root.config(format);
            let (node, data) = fixture(&root, format);
            let metadata = MergeMetadata {
                author: "Solo <solo@example.invalid>".into(),
                committer: "Solo <solo@example.invalid>".into(),
                timestamp: 2,
                message: b"solo squash\n".to_vec(),
            };
            let built = node
                .runtime()
                .block_on(node.prepare_merge_bundle_with_options_in(
                    &node.request_context(),
                    &data.target_ref,
                    &data.source_ref,
                    &RefVisibility::new(),
                    &metadata,
                    Default::default(),
                    MergeProfile::PathMergeV1,
                    MergeCommitStyle::Squash,
                ))
                .unwrap();
            let MergePreparation::Clean(plan) = built.outcome else {
                panic!("clean squash");
            };
            let epoch = node
                .runtime()
                .block_on(node.materialize_admission())
                .unwrap()
                .basis()
                .body()
                .policy_epoch;
            let candidate = Candidate {
                data,
                binding: CandidateBinding {
                    merge_base: plan.base,
                    commit: plan.commit,
                },
                epoch,
                bundle: built.bundle.unwrap(),
            };
            let path = root.0.join("credentials");
            let head = grants(&node, &path);
            replace(
                &path,
                &(head + &row('a', OWNER, "pulls-read,pulls-write,merges-write")),
            );
            let server = Server::start(node, &path, 2, true, false);
            open(&server.client, &candidate);
            let squash_form = merge_form(&candidate, &[]) + "&method=squash";
            let merged = send(
                &server.client,
                "merge",
                'a',
                "solo-squash",
                &squash_form,
                Some(&candidate.bundle),
                false,
            );
            accepted(&merged);
            assert!(merged.body.contains("\"method\":\"squash\""));
            assert!(merged.body.contains("no review required by policy alg:"));
            let _ = server.finish();
            let node = reopen(&config);
            assert_eq!(
                node.runtime()
                    .block_on(node.materialize_admission())
                    .unwrap()
                    .snapshot()
                    .refs[&candidate.data.target_ref],
                candidate.binding.commit
            );
            node.shutdown().unwrap();
        }

        // 3. Solo rebase merge on unprotected branch (AC 1).
        {
            let root = Scratch::new();
            let config = root.config(format);
            let (node, base_cand) = prepared(&root, format);
            let open_session = LoopbackReceiveSession::authenticated(
                OWNER,
                IdempotencyKey::new(b"open-solo-rebase".to_vec()).unwrap(),
            );
            let (_, open_out) = node
                .runtime()
                .block_on(node.admit_pull_request_durable_in(
                    &node.request_context(),
                    &open_session,
                    &PullRequestCommand {
                        number: PullRequestNumber::FIRST,
                        expected_version: ExpectedVersion::NewStream,
                        action: PullRequestAction::Open,
                        data: base_cand.data.clone(),
                    },
                    Default::default(),
                ))
                .unwrap();
            assert!(matches!(
                open_out.outcome,
                DecisionOutcome::Committed { .. }
            ));
            let subject = ReviewSubject {
                pull_request: PullRequestNumber::FIRST,
                pull_request_version: fgit_forge::AggregateVersion::FIRST,
                source_ref: base_cand.data.source_ref.clone(),
                target_ref: base_cand.data.target_ref.clone(),
                source_tip: base_cand.data.source_tip,
                target_tip: base_cand.data.target_tip,
                policy_epoch: base_cand.epoch,
            };
            let rebased = node
                .runtime()
                .block_on(node.prepare_pull_request_rebase_bundle_in(
                    &node.request_context(),
                    &subject,
                    &RefVisibility::new(),
                    base_cand.binding.merge_base,
                    &RebaseCommitter {
                        identity: "Solo Rebaser <solo@example.invalid>".into(),
                        timestamp: 19,
                    },
                    Default::default(),
                    EmptyCommitPolicy::Stop,
                ))
                .unwrap();
            let RebasePreparation::Clean(plan) = rebased.preparation.outcome else {
                panic!("clean rebase");
            };
            let candidate = Candidate {
                data: base_cand.data,
                binding: CandidateBinding {
                    merge_base: base_cand.binding.merge_base,
                    commit: plan.commit,
                },
                epoch: base_cand.epoch,
                bundle: rebased.preparation.bundle.unwrap(),
            };
            let path = root.0.join("credentials");
            let head = grants(&node, &path);
            replace(
                &path,
                &(head + &row('a', OWNER, "pulls-read,pulls-write,merges-write")),
            );
            let server = Server::start(node, &path, 1, true, false);
            let rebase_form = merge_form(&candidate, &[]) + "&method=rebase";
            let merged = send(
                &server.client,
                "merge",
                'a',
                "solo-rebase",
                &rebase_form,
                Some(&candidate.bundle),
                false,
            );
            accepted(&merged);
            assert!(merged.body.contains("\"method\":\"rebase\""));
            assert!(merged.body.contains("no review required by policy alg:"));
            let _ = server.finish();
            let node = reopen(&config);
            assert_eq!(
                node.runtime()
                    .block_on(node.materialize_admission())
                    .unwrap()
                    .snapshot()
                    .refs[&candidate.data.target_ref],
                candidate.binding.commit
            );
            node.shutdown().unwrap();
        }
    }
}

#[test]
fn omitted_reviewers_cannot_bypass_branch_rule_late_rule_or_self_approval_across_second_token() {
    for format in [GitHashAlgorithm::Sha1, GitHashAlgorithm::Sha256] {
        // AC 3: Candidate prepared at epoch 1 (no rule); rule added advancing to epoch 2
        // BEFORE publication -> merge omitting reviewers at epoch 1 is REFUSED at the new basis.
        {
            let root = Scratch::new();
            let (node, mut candidate) = prepared(&root, format);
            let open_session = LoopbackReceiveSession::authenticated(
                OWNER,
                IdempotencyKey::new(b"open-ac3".to_vec()).unwrap(),
            );
            let (_, out) = node
                .runtime()
                .block_on(node.admit_pull_request_durable_in(
                    &node.request_context(),
                    &open_session,
                    &PullRequestCommand {
                        number: PullRequestNumber::FIRST,
                        expected_version: ExpectedVersion::NewStream,
                        action: PullRequestAction::Open,
                        data: candidate.data.clone(),
                    },
                    Default::default(),
                ))
                .unwrap();
            assert!(matches!(out.outcome, DecisionOutcome::Committed { .. }));
            let stale_epoch_form = merge_form(&candidate, &[]);

            // Add rule for 1 approval (naming OWNER and REVIEWER in the eligible pool
            // so we ALSO test AC 4 self-approval via a second token of OWNER!).
            let prot_cmd = ProtectionCommand {
                expected_version: ExpectedVersion::NewStream,
                expected_epoch: candidate.epoch,
                protection: ReviewProtection {
                    ref_policy: None,
                    administrators: vec![OWNER],
                    branches: vec![ProtectedBranch {
                        path_reviews: Vec::new(),
                        required_candidate_checks: Vec::new(),
                        require_merge_queue: false,
                        required_approvals: 1,
                        required_checks: Vec::new(),
                        name: candidate.data.target_ref.clone(),
                        reviewers: vec![OWNER, REVIEWER],
                        allowed_merge_methods: Default::default(),
                        approval_survival: Default::default(),
                        require_authenticated_reviewers: false,
                    }],
                },
            };
            let prot_session = LoopbackReceiveSession::authenticated(
                OWNER,
                IdempotencyKey::new(b"install-rule-ac234".to_vec()).unwrap(),
            );
            let (_, prot_out) = node
                .runtime()
                .block_on(node.admit_review_protection_durable_in(
                    &node.request_context(),
                    &prot_session,
                    &prot_cmd,
                    Default::default(),
                ))
                .unwrap();
            assert!(matches!(
                prot_out.outcome,
                DecisionOutcome::Committed { .. }
            ));
            candidate.epoch = node
                .runtime()
                .block_on(node.read_review_protection_in(&node.request_context()))
                .unwrap()
                .policy_epoch;

            let path = root.0.join("credentials");
            let head = grants(&node, &path);
            // Token 'a' = OWNER (pulls + merges); Token '1' = SECOND token of SAME account OWNER (reviews-write);
            // Token 'b' = REVIEWER (reviews-write); Token 'e' = SECOND (reviews-write).
            replace(
                &path,
                &(head
                    + &row('a', OWNER, "pulls-read,pulls-write,merges-write")
                    + &row('1', OWNER, "reviews-write")
                    + &row('b', REVIEWER, "reviews-write")
                    + &row('e', SECOND, "reviews-write")),
            );
            let server = Server::start(node, &path, 8, true, false);

            // Browser/HTTP read shows protected branch policy BEFORE merge button is pressed!
            let pr = get(&server.client, "/api/v1/pulls/1", 'a'); // 1
            status(&pr, 200);
            assert!(
                pr.body.contains("\"review_required\":true")
                    && pr.body.contains("\"required_approvals\":1"),
                "protected branch policy must be shown: {}",
                pr.body
            );

            // AC 3: Stale epoch 1 candidate prepared before rule was added -> REFUSED!
            refused(&send(
                &server.client,
                "merge",
                'a',
                "stale-before-rule",
                &stale_epoch_form,
                Some(&candidate.bundle),
                false,
            )); // 2

            // AC 2 & AC 4: Current epoch 2 merge omitting reviewers BEFORE any approval -> REFUSED!
            let current_omitted = merge_form(&candidate, &[]);
            refused(&send(
                &server.client,
                "merge",
                'a',
                "no-approval-yet",
                &current_omitted,
                Some(&candidate.bundle),
                false,
            )); // 3

            // AC 4: Self-approval using a SECOND token ('1') of the SAME account (OWNER) ->
            // vote may record, but CANNOT satisfy the merge gate -> REFUSED!
            let self_vote = send(
                &server.client,
                "reviews/approve",
                '1',
                "self-approve-second-token",
                &review_form(&candidate, 0),
                Some(&candidate.bundle),
                false,
            ); // 4
            assert!(
                self_vote.status == 200 || self_vote.status == 409,
                "expected 200 or 409 for self-approval vote with valid second token, got: {} {}",
                self_vote.status,
                self_vote.body
            );
            refused(&send(
                &server.client,
                "merge",
                'a',
                "merge-after-self-approve",
                &current_omitted,
                Some(&candidate.bundle),
                false,
            )); // 5

            // AC 2: Independent REVIEWER approves exact candidate ->
            accepted(&send(
                &server.client,
                "reviews/approve",
                'b',
                "independent-approve",
                &review_form(&candidate, 0),
                Some(&candidate.bundle),
                false,
            )); // 6

            // Deliver 4: Asking for MORE review (explicitly adding SECOND on top of policy's
            // REVIEWER) is STILL refused while SECOND hasn't approved!
            let stricter = merge_form(&candidate, &[SECOND]);
            refused(&send(
                &server.client,
                "merge",
                'a',
                "stricter-than-policy",
                &stricter,
                Some(&candidate.bundle),
                false,
            )); // 7

            // AC 2 Permitted twin: Omitting extra reviewers after REVIEWER approved -> COMMITS!
            let committed = send(
                &server.client,
                "merge",
                'a',
                "policy-satisfied-merge",
                &current_omitted,
                Some(&candidate.bundle),
                false,
            ); // 8
            accepted(&committed);
            assert!(committed.body.contains("\"required_reviewers\":[]"));
            assert!(committed.body.contains("review required by policy alg:"));
            let _ = server.finish();
        }
    }
}
