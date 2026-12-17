//! Real complete-series queue rebase over authenticated TCP, including durable
//! original-outcome recovery and independently enforced network capabilities.
#[path = "../queue_preparation_http/support.rs"]
pub mod support;
use support::*;

use fgit_forge::event::queue::QueueAction;
use fgit_forge::event::review::{CandidateBinding, ReviewSubject};
use fgit_forge::preparation::rebase::{EmptyCommitPolicy, RebaseCommitter, RebasePreparation};
use fgit_forge::{AggregateVersion, ForgeEventPayload, PullRequestNumber, QueueNumber};
use fgit_node::OneNode;
use fgit_types::{GitHashAlgorithm, GitOid, RefName};
use fgit_wire::visibility::RefVisibility;
use std::collections::BTreeMap;
use std::io::Write;
use std::net::Shutdown;

const ROUTE: &str = "/api/v1/queues/1/land-rebase";

fn prepare(f: &QueueFixture) -> (Candidate, Vec<GitOid>) {
    let node = f.node();
    let before = generation(node);
    let subject = ReviewSubject {
        pull_request: PullRequestNumber::FIRST,
        pull_request_version: AggregateVersion::FIRST,
        source_ref: f.data.source_ref.clone(),
        target_ref: f.data.target_ref.clone(),
        source_tip: f.data.source_tip,
        target_tip: f.data.target_tip,
        policy_epoch: f.epoch,
    };
    let prepared = node
        .runtime()
        .block_on(node.prepare_pull_request_rebase_bundle_in(
            &node.request_context(),
            &subject,
            &RefVisibility::new(),
            f.native.base,
            &RebaseCommitter {
                identity: "Queue rebaser <queue@example.invalid>".into(),
                timestamp: 17,
            },
            Default::default(),
            EmptyCommitPolicy::Stop,
        ))
        .unwrap();
    let RebasePreparation::Clean(plan) = prepared.preparation.outcome else {
        panic!("disjoint edits must produce a complete two-commit series");
    };
    assert_eq!(plan.steps.len(), 2);
    let candidate = Candidate {
        data: f.data.clone(),
        binding: CandidateBinding {
            merge_base: f.native.base,
            commit: plan.commit,
        },
        epoch: f.epoch,
        bundle: prepared.preparation.bundle.unwrap(),
    };
    let inspected = node
        .runtime()
        .block_on(node.inspect_pull_request_rebase_bundle_in(
            &node.request_context(),
            &subject,
            f.native.base,
            plan.commit,
            &candidate.bundle,
            &RefVisibility::new(),
            None,
            &Default::default(),
        ))
        .unwrap();
    assert_eq!(inspected.commits.len(), 2);
    assert_eq!(inspected.commits[0].parent, f.data.target_tip);
    assert_eq!(inspected.commits[1].parent, inspected.commits[0].id);
    assert_eq!(inspected.commits[1].id, plan.commit);
    let rewritten = inspected
        .commits
        .iter()
        .map(|commit| commit.id)
        .collect::<Vec<_>>();
    for commit in &rewritten {
        assert!(
            node.read_git_object(*commit).is_err(),
            "preparation/inspection stays private"
        );
    }
    assert_eq!(generation(node), before);
    (candidate, rewritten)
}

fn command(f: &QueueFixture, candidate: &Candidate) -> String {
    format!(
        concat!(
            "expected_incarnation={}&object_format={}&expected_version=2&expected_policy_epoch={}",
            "&pull_request=1&expected_pull_request_version=1&source_ref_hex={}&target_ref_hex={}",
            "&expected_source_tip={}&expected_target_tip={}&merge_base={}&expected_commit={}"
        ),
        f.node().repository_incarnation_id(),
        candidate.data.source_tip.algorithm().as_str(),
        candidate.epoch.get(),
        hex(candidate.data.source_ref.as_bytes()),
        hex(candidate.data.target_ref.as_bytes()),
        candidate.data.source_tip,
        candidate.data.target_tip,
        candidate.binding.merge_base,
        candidate.binding.commit,
    )
}

fn refs(node: &OneNode) -> BTreeMap<RefName, GitOid> {
    node.runtime()
        .block_on(node.materialize_admission())
        .unwrap()
        .snapshot()
        .refs
        .clone()
}

fn refused_with(reply: &Reply, code: &str) {
    refused(reply);
    assert!(
        reply.body.contains(&format!("\"refusal_code\":\"{code}\"")),
        "{}",
        reply.raw
    );
    assert!(reply.body.contains("\"refs_changed\":false"));
}

fn unchanged(node: &OneNode, original: &BTreeMap<RefName, GitOid>, candidate: &Candidate) {
    assert_eq!(&refs(node), original);
    let queue = node
        .runtime()
        .block_on(node.read_queue_in(
            &node.request_context(),
            &RefVisibility::new(),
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
        "refused series was not staged"
    );
}

fn landed(
    node: &OneNode,
    original: &BTreeMap<RefName, GitOid>,
    candidate: &Candidate,
    rewritten: &[GitOid],
    tree: GitOid,
) {
    let mut expected_refs = original.clone();
    expected_refs.insert(candidate.data.target_ref.clone(), candidate.binding.commit);
    assert_eq!(refs(node), expected_refs, "only the target branch moves");
    let mut parent = candidate.data.target_tip;
    for id in rewritten {
        let object = node.read_git_object(*id).unwrap();
        let body = std::str::from_utf8(object.payload()).unwrap();
        let parents = body
            .lines()
            .filter_map(|line| line.strip_prefix("parent "))
            .collect::<Vec<_>>();
        assert_eq!(parents, vec![parent.to_string()]);
        parent = *id;
    }
    assert_eq!(parent, candidate.binding.commit);
    let final_object = node.read_git_object(parent).unwrap();
    assert!(
        std::str::from_utf8(final_object.payload())
            .unwrap()
            .starts_with(&format!("tree {tree}\n"))
    );
    let request = node.request_context();
    let selected = node
        .runtime()
        .block_on(node.read_queue_in(&request, &RefVisibility::new(), QueueNumber::FIRST, None))
        .unwrap();
    let queue = selected.queue.unwrap();
    assert_eq!(queue.version.get(), 4);
    assert_eq!(
        queue.deterministic_order(),
        vec![PullRequestNumber::try_new(2).unwrap()]
    );
    assert!(queue.active_batch.is_none());
    let pulls = node
        .runtime()
        .block_on(node.read_pull_requests_in(
            &request,
            &RefVisibility::new(),
            0,
            100,
            Some(selected.source_head),
        ))
        .unwrap();
    let first = &pulls.pull_requests[0].event;
    assert_eq!(first.version.get(), 2);
    let ForgeEventPayload::MergeCommittedNative(merge) = &first.payload else {
        panic!("queue landing must publish the native PR merge");
    };
    assert_eq!(merge.merge_commit, candidate.binding.commit);
    assert_eq!(merge.source_tip, candidate.data.source_tip);
    assert_eq!(merge.target_tip_before, candidate.data.target_tip);
    assert_eq!(pulls.pull_requests[1].event.version.get(), 1);
    let history = node
        .runtime()
        .block_on(node.snapshot_history_in(&request))
        .unwrap();
    let decision = history.last().unwrap();
    assert_eq!(decision.batch.decisions.len(), 1);
    assert_eq!(decision.batch.committed_rcrs.len(), 1);
    assert_eq!(decision.forge_events.len(), 3);
    let ForgeEventPayload::MergeQueueChangedNative(formed) = &decision.forge_events[0].payload
    else {
        panic!("queue formation must share the native merge decision");
    };
    let ForgeEventPayload::MergeQueueChangedNative(completed) = &decision.forge_events[2].payload
    else {
        panic!("queue completion must share the native merge decision");
    };
    let QueueAction::BatchFormed { batch_id, entries } = &formed.action else {
        panic!("missing queue formation");
    };
    assert_eq!(entries, &[PullRequestNumber::FIRST]);
    assert!(
        matches!(&decision.forge_events[1].payload, ForgeEventPayload::MergeCommittedNative(value) if value == merge)
    );
    assert!(
        matches!(&completed.action, QueueAction::BatchLanded { batch_id: end, entries: done, target_tip } if end == batch_id && done == entries && *target_tip == candidate.binding.commit)
    );
}

#[test]
fn complete_series_landing_requires_review_and_recovers_the_original_lost_response() {
    for format in [GitHashAlgorithm::Sha1, GitHashAlgorithm::Sha256] {
        // Queue publication is independently enabled; membership writes are off.
        let mut f = QueueFixture::new_rebase(format, true, false, true);
        let before = generation(f.node());
        let original = refs(f.node());
        let tree = f.expected_tree();
        let (candidate, rewritten) = prepare(&f);
        let command = command(&f, &candidate);
        let server = f.start(2, true);
        let missing = land(&server.client, ROUTE, "lost-rebase", &command, None, false);
        status(&missing, 503);
        assert!(missing.body.contains("outcome_unknown"));
        let absent = lookup(&server.client, 'c', "lost-rebase");
        status(&absent, 200);
        assert!(absent.body.contains("key_not_observed"));
        let _ = server.finish();
        f.reopen();
        assert_eq!(generation(f.node()), before);
        unchanged(f.node(), &original, &candidate);

        let server = f.start(1, true);
        let denied = land(
            &server.client,
            ROUTE,
            "missing-rebase-review",
            &command,
            Some(&candidate.bundle),
            true,
        );
        refused_with(&denied, "EvidenceMissing");
        let _ = server.finish();
        f.reopen();
        unchanged(f.node(), &original, &candidate);

        let server = f.start(3, true);
        accepted(&send(
            &server.client,
            "reviews/approve",
            'b',
            "review-rebase-series",
            &(review_form(&candidate, 0) + "&method=rebase"),
            Some(&candidate.bundle),
            true,
        ));
        assert_eq!(
            land(
                &server.client,
                ROUTE,
                "missing-rebase-review",
                &command,
                None,
                true
            ),
            denied
        );
        let mut lost = connection(&server.client);
        lost.write_all(&land_wire(
            &server.client,
            ROUTE,
            "lost-rebase",
            &command,
            Some(&candidate.bundle),
            false,
        ))
        .unwrap();
        lost.shutdown(Shutdown::Write).unwrap();
        drop(lost);
        // Finish the original request before retrying without its bundle.
        assert_eq!(server.finish().accepted_sessions(), 3);
        f.reopen();
        assert_eq!(
            generation(f.node()),
            before + 3,
            "one refusal, one review, one landing"
        );
        landed(f.node(), &original, &candidate, &rewritten, tree);

        let server = f.start(5, true);
        let published = land(&server.client, ROUTE, "lost-rebase", &command, None, false);
        accepted(&published);
        assert!(
            published
                .body
                .contains("\"name\":\"land-rebase\",\"method\":\"rebase\"")
        );
        assert!(published.body.contains("\"refs_changed\":true"));
        assert!(published.body.contains(&MERGER.to_string()));
        assert_eq!(
            land(
                &server.client,
                ROUTE,
                "lost-rebase",
                &command,
                Some(&[]),
                true
            ),
            published
        );
        let outcome = lookup(&server.client, 'c', "lost-rebase");
        status(&outcome, 200);
        let publication = document(published.body.as_bytes());
        assert!(outcome.body.contains(text_field(&publication, "tx_id")));
        assert!(outcome.body.contains("committed"));
        assert_eq!(
            land(
                &server.client,
                ROUTE,
                "missing-rebase-review",
                &command,
                None,
                false
            ),
            denied
        );
        let changed = land(
            &server.client,
            ROUTE,
            "lost-rebase",
            &replace_field(&command, "expected_version", "4"),
            Some(&candidate.bundle),
            true,
        );
        status(&changed, 409);
        assert!(changed.body.contains("idempotency_key_reuse"));
        assert_eq!(server.finish().accepted_sessions(), 5);
        f.reopen();
        assert_eq!(
            generation(f.node()),
            before + 3,
            "recovery never creates another decision"
        );
    }
}

fn withheld_landing(client: &Endpoint, token: char) -> Reply {
    exchange(
        client,
        &request(
            client,
            "POST",
            ROUTE,
            token,
            "Content-Type: multipart/form-data; boundary=queue-http-preparation\r\nContent-Length: 60000\r\nExpect: 100-continue\r\nIdempotency-Key: unaccepted-rebase\r\n",
            &[],
        ),
        false,
    )
}

#[test]
fn rebase_landing_enforces_independent_grants_and_live_target_ref_ceilings() {
    for format in [GitHashAlgorithm::Sha1, GitHashAlgorithm::Sha256] {
        let mut f = QueueFixture::new_rebase(format, false, true, false);
        let before = generation(f.node());
        let original_refs = refs(f.node());
        let tree = f.expected_tree();
        let (candidate, rewritten) = prepare(&f);
        let command = command(&f, &candidate);
        let server = f.start(1, true);
        let disabled = withheld_landing(&server.client, 'c');
        status(&disabled, 403);
        assert!(!disabled.raw.contains("100 Continue"));
        let _ = server.finish();
        f.reopen();
        assert_eq!(generation(f.node()), before);
        unchanged(f.node(), &original_refs, &candidate);

        f.native.config = f.native.config.clone().with_http_queue_landings();
        f.reopen();
        let original = std::fs::read_to_string(&f.credentials).unwrap();
        let target = format!("exact:{}", hex(f.data.target_ref.as_bytes()));
        assert_eq!(original.matches(&target).count(), 1);
        let server = f.start(8, true);
        for token in ['a', 'b'] {
            let denied = withheld_landing(&server.client, token);
            status(&denied, 403);
            assert!(!denied.raw.contains("100 Continue"));
        }
        replace(&f.credentials, &original.replace(&target, "none"));
        let denied = land(
            &server.client,
            ROUTE,
            "scope-reusable-rebase",
            &command,
            Some(&candidate.bundle),
            false,
        );
        status(&denied, 403);
        assert!(denied.body.contains("ref_write_scope_denied"));
        let absent = lookup(&server.client, 'c', "scope-reusable-rebase");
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
                ROUTE,
                "scope-reusable-rebase",
                &command,
                Some(&candidate.bundle),
                true,
            ),
            403,
        );
        replace(&f.credentials, &original);
        accepted(&land(
            &server.client,
            ROUTE,
            "scope-reusable-rebase",
            &command,
            Some(&candidate.bundle),
            true,
        ));
        replace(&f.credentials, &original.replace(&target, "none"));
        status(
            &land(
                &server.client,
                ROUTE,
                "scope-reusable-rebase",
                &command,
                None,
                false,
            ),
            403,
        );
        let outcome = lookup(&server.client, 'c', "scope-reusable-rebase");
        status(&outcome, 200);
        assert!(outcome.body.contains("committed"));
        assert_eq!(server.finish().accepted_sessions(), 8);
        f.reopen();
        assert_eq!(
            generation(f.node()),
            before + 1,
            "authorization failures consume no key or decision"
        );
        landed(f.node(), &original_refs, &candidate, &rewritten, tree);
    }
}

#[test]
fn queue_rebase_keeps_method_and_stale_queue_refusals_immutable_after_restart() {
    for format in [GitHashAlgorithm::Sha1, GitHashAlgorithm::Sha256] {
        let mut f = QueueFixture::new_rebase(format, false, true, true);
        let before = generation(f.node());
        let original = refs(f.node());
        let tree = f.expected_tree();
        let (candidate, rewritten) = prepare(&f);
        let command = command(&f, &candidate);
        let stale_command = replace_field(&command, "expected_version", "1");
        let server = f.start(2, true);
        let wrong = land(
            &server.client,
            "/api/v1/queues/1/land-squash",
            "wrong-rebase-method",
            &command,
            Some(&candidate.bundle),
            false,
        );
        refused_with(&wrong, "EvidenceInvalid");
        let stale = land(
            &server.client,
            ROUTE,
            "stale-rebase-queue",
            &stale_command,
            Some(&candidate.bundle),
            true,
        );
        refused_with(&stale, "EvidenceStale");
        let _ = server.finish();
        f.reopen();
        assert_eq!(generation(f.node()), before + 2);
        unchanged(f.node(), &original, &candidate);

        let server = f.start(5, true);
        assert_eq!(
            land(
                &server.client,
                "/api/v1/queues/1/land-squash",
                "wrong-rebase-method",
                &command,
                None,
                true
            ),
            wrong
        );
        let changed = land(
            &server.client,
            ROUTE,
            "wrong-rebase-method",
            &command,
            Some(&candidate.bundle),
            false,
        );
        status(&changed, 409);
        assert!(changed.body.contains("idempotency_key_reuse"));
        accepted(&land(
            &server.client,
            ROUTE,
            "right-rebase-method",
            &command,
            Some(&candidate.bundle),
            true,
        ));
        assert_eq!(
            land(
                &server.client,
                ROUTE,
                "stale-rebase-queue",
                &stale_command,
                None,
                false
            ),
            stale
        );
        assert_eq!(
            land(
                &server.client,
                "/api/v1/queues/1/land-squash",
                "wrong-rebase-method",
                &command,
                Some(&[]),
                true
            ),
            wrong
        );
        let _ = server.finish();
        f.reopen();
        assert_eq!(generation(f.node()), before + 3);
        landed(f.node(), &original, &candidate, &rewritten, tree);
    }
}

#[test]
fn queue_preparation_serves_the_complete_replay_only_for_its_original_head() {
    const PATH: &str = "/api/v1/queues/1/prepare-rebase";
    for format in [GitHashAlgorithm::Sha1, GitHashAlgorithm::Sha256] {
        let mut f = QueueFixture::new_rebase(format, false, true, false);
        let before = generation(f.node());
        let original = refs(f.node());
        let (candidate, _) = prepare(&f);
        let body = format!(
            concat!(
                "expected_incarnation={}&expected_queue_version=2&pull_request=1",
                "&object_format={}&profile=path-v1&pull_request_version=1&policy_epoch={}",
                "&source_ref_hex={}&target_ref_hex={}&source_tip={}&target_tip={}&upstream={}",
                "&committer=Queue+rebaser+%3Cqueue%40example.invalid%3E&timestamp=17&empty=stop"
            ),
            f.node().repository_incarnation_id(),
            format.as_str(),
            f.epoch.get(),
            hex(f.data.source_ref.as_bytes()),
            hex(f.data.target_ref.as_bytes()),
            f.data.source_tip,
            f.data.target_tip,
            f.native.base,
        );
        let server = f.start(10, true);
        for token in ['d', 'e', 'f'] {
            let refused = binary_exchange(
                &server.client,
                &request(
                    &server.client,
                    "POST",
                    PATH,
                    token,
                    "Content-Type: application/x-www-form-urlencoded\r\nContent-Length: 4096\r\nExpect: 100-continue\r\n",
                    &[],
                ),
                false,
            );
            assert_eq!(refused.status, 403);
            assert!(!refused.head.contains("100 Continue"));
        }
        let send = |body: &str| {
            binary_exchange(
                &server.client,
                &request(
                    &server.client,
                    "POST",
                    PATH,
                    'a',
                    &format!(
                        "Content-Type: application/x-www-form-urlencoded\r\nContent-Length: {}\r\n",
                        body.len()
                    ),
                    body.as_bytes(),
                ),
                true,
            )
        };
        for (invalid, status) in [
            (replace_field(&body, "pull_request", "2"), 409),
            (replace_field(&body, "expected_queue_version", "1"), 409),
            (
                replace_field(&body, "expected_incarnation", &"ab".repeat(16)),
                409,
            ),
            (body.replace("&expected_queue_version=2", ""), 400),
            (format!("{body}&expected_queue_version=2"), 400),
            (format!("{body}&method=squash"), 400),
        ] {
            let refused = send(&invalid);
            assert_eq!(refused.status, status, "{invalid}: {:?}", refused);
            assert!(!refused.head.contains("multipart/mixed"));
        }
        let reply = send(&body);
        assert_eq!(
            reply.status,
            200,
            "{}",
            String::from_utf8_lossy(&reply.body)
        );
        let boundary = reply
            .head
            .lines()
            .find_map(|line| line.strip_prefix("Content-Type: multipart/mixed; boundary="))
            .unwrap()
            .trim();
        let body = reply
            .body
            .strip_suffix(format!("\r\n--{boundary}--\r\n").as_bytes())
            .unwrap();
        let prefix = body.strip_suffix(candidate.bundle.as_slice()).unwrap();
        assert!(
            prefix.ends_with(b"\r\n\r\n"),
            "complete native bundle is the binary part"
        );
        let start = prefix
            .windows(4)
            .position(|part| part == b"\r\n\r\n")
            .unwrap()
            + 4;
        let delimiter = format!("\r\n--{boundary}\r\n");
        let end = prefix[start..]
            .windows(delimiter.len())
            .position(|part| part == delimiter.as_bytes())
            .unwrap()
            + start;
        let metadata = document(&prefix[start..end]);
        assert_eq!(text_field(&metadata, "type"), "queue_rebase_preparation");
        assert_eq!(text_field(&metadata, "state"), "clean");
        assert_eq!(
            text_field(&metadata, "candidate_commit"),
            candidate.binding.commit.to_string()
        );
        let queue = field(&metadata, "queue");
        assert_eq!(field(queue, "number"), &fgit_schema::json::number(1));
        assert_eq!(
            field(queue, "expected_version"),
            &fgit_schema::json::number(2)
        );
        assert_eq!(server.finish().accepted_sessions(), 10);
        f.reopen();
        assert_eq!(generation(f.node()), before);
        unchanged(f.node(), &original, &candidate);
    }
}
