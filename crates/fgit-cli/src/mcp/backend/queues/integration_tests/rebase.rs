//! Actual two-commit rebases cross the MCP boundary with original queue custody.
use super::candidate::protect;
use super::*;
use fgit_forge::PullRequestNumber;
use fgit_forge::event::review::ReviewSubject;
use fgit_forge::preparation::rebase::{EmptyCommitPolicy, RebaseCommitter, RebasePreparation};
use fgit_types::GitOid;

fn prepare(backend: &NodeTools, fixture: &Fixture, epoch: u64, key: &str) -> (Object, [GitOid; 2]) {
    let subject = ReviewSubject {
        pull_request: PullRequestNumber::try_new(7).unwrap(),
        pull_request_version: AggregateVersion::FIRST,
        source_ref: reference("refs/heads/topic"),
        target_ref: reference("refs/heads/main"),
        source_tip: fixture.source,
        target_tip: fixture.target,
        policy_epoch: PolicyEpoch::try_new(epoch).unwrap(),
    };
    let held = selected_head(backend);
    let request = fgit_cli::command_request_context(&backend.node);
    let prepared = backend
        .node
        .runtime()
        .block_on(backend.node.prepare_pull_request_rebase_bundle_in(
            &request,
            &subject,
            &Default::default(),
            fixture.base,
            &RebaseCommitter {
                identity: "Rebaser <rebaser@example.invalid>".into(),
                timestamp: 3,
            },
            Default::default(),
            EmptyCommitPolicy::Stop,
        ))
        .unwrap();
    let RebasePreparation::Clean(plan) = prepared.preparation.outcome else {
        panic!("disjoint changes must produce the complete rebase series")
    };
    assert_eq!(plan.steps.len(), 2);
    assert_eq!(
        [plan.steps[0].original, plan.steps[1].original],
        [fixture.first_source, fixture.source]
    );
    let commits = [plan.steps[0].rewritten, plan.steps[1].rewritten];
    assert_eq!(commits[1], plan.commit);
    assert_eq!(selected_head(backend), held);
    let mut offered = fixture.command(LAND_REBASE, 1, 1, 7, key);
    offered.insert("expected_policy_epoch".into(), text(epoch.to_string()));
    offered.insert("merge_base".into(), text(fixture.base.to_string()));
    offered.insert("candidate_commit".into(), text(plan.commit.to_string()));
    let bundle = prepared.preparation.bundle.unwrap();
    assert!(bundle.len() <= 24 * 1024);
    offered.insert(
        "bundle_hex_chunks".into(),
        Value::Array(
            bundle
                .chunks(8192)
                .map(|chunk| text(super::super::super::hex(chunk)))
                .collect(),
        ),
    );
    (offered, commits)
}

fn uncertain(backend: &mut NodeTools, name: &str, args: Object) {
    let mut server = protocol::Server::new(backend).unwrap();
    server.receive(backend, INIT.as_bytes()).unwrap();
    assert!(server.receive(backend, READY.as_bytes()).is_none());
    let response = server
        .receive(backend, message(2, name, args).as_bytes())
        .unwrap();
    let result = response.object().unwrap()["result"].object().unwrap();
    assert_eq!(result["isError"], Value::Bool(true));
    let content = result["structuredContent"].object().unwrap();
    assert_eq!(content["code"], text("queue_mutation_outcome_unknown"));
    assert_eq!(content["terminal"], Value::Bool(false));
    assert_eq!(content["outcome_unknown"], Value::Bool(true));
}

#[test]
fn complete_rebase_lands_atomically_and_recovers_without_upload_after_reopen() {
    for format in [GitHashAlgorithm::Sha1, GitHashAlgorithm::Sha256] {
        let fixture = Fixture::rebase_series(format);
        let mut backend = NodeTools::open(fixture.options.clone()).unwrap();
        invoke(
            &mut backend,
            ENQUEUE,
            fixture.command(ENQUEUE, 1, 0, 7, "enqueue-rebase"),
        );
        protect(&backend, 0, 1, false);
        let (offered, commits) = prepare(&backend, &fixture, 2, "land-original-rebase");
        assert!(
            commits
                .iter()
                .all(|commit| backend.node.read_git_object(*commit).is_err())
        );
        let before_refs = refs(&backend);
        let held = selected_head(&backend);
        backend.options.queues.land = false;
        assert_eq!(
            backend.call(LAND_REBASE, &Object::new()).unwrap_err().code,
            "tool_not_granted"
        );
        assert!(!backend.tools().iter().any(|tool| tool.name == LAND_REBASE));
        assert_eq!(selected_head(&backend), held);
        backend.options.queues.land = true;
        backend.options.queues.read = false;
        backend.options.queues.write = false;
        assert!(
            !backend.options.reads.source()
                && !backend.options.reads.pulls()
                && !backend.options.writes.any()
        );

        let mut absent = offered.clone();
        absent.remove("bundle_hex_chunks");
        uncertain(&mut backend, LAND_REBASE, absent.clone());
        let mut damaged = offered.clone();
        damaged.insert("bundle_hex_chunks".into(), Value::Array(vec![text("00ff")]));
        uncertain(&mut backend, LAND_REBASE, damaged);
        assert_eq!(selected_head(&backend), held);
        assert_eq!(refs(&backend), before_refs);

        let landed = invoke(&mut backend, LAND_REBASE, offered.clone());
        assert_eq!(value(&landed, "outcome"), "committed");
        assert_eq!(value(&landed, "action"), "land-rebase");
        assert_eq!(landed.object().unwrap()["refs_changed"], Value::Bool(true));
        assert_eq!(
            landed.object().unwrap()["principal_id"],
            text(actor().to_string())
        );
        let action = landed.object().unwrap()["proposed_action"]
            .object()
            .unwrap();
        assert_eq!(action["method"], text("rebase"));
        assert_eq!(action["candidate_commit"], text(commits[1].to_string()));
        assert_eq!(action["merge_base"], text(fixture.base.to_string()));
        assert!(!action.contains_key("bundle_hex_chunks"));
        assert!(
            !landed
                .encode(MAX_RESPONSE)
                .unwrap()
                .contains("land-original-rebase")
        );
        let mut expected_refs = before_refs;
        expected_refs.insert(reference("refs/heads/main"), commits[1]);
        assert_eq!(refs(&backend), expected_refs);
        assert_eq!(
            refs(&backend)[&reference("refs/heads/topic")],
            fixture.source
        );
        for (commit, parent) in [(commits[0], fixture.target), (commits[1], commits[0])] {
            let object = backend.node.read_git_object(commit).unwrap();
            let parents: Vec<_> = std::str::from_utf8(object.payload())
                .unwrap()
                .lines()
                .filter(|line| line.starts_with("parent "))
                .map(str::to_owned)
                .collect();
            assert_eq!(parents, [format!("parent {parent}")]);
        }
        let context = fgit_cli::command_request_context(&backend.node);
        let history = backend
            .node
            .runtime()
            .block_on(backend.node.snapshot_history_in(&context))
            .unwrap();
        let decision = history.last().unwrap();
        assert_eq!(decision.batch.decisions.len(), 1);
        assert_eq!(decision.batch.committed_rcrs.len(), 1);
        assert_eq!(decision.forge_events.len(), 3);
        assert_eq!(
            decision
                .forge_events
                .iter()
                .map(|event| event.version.get())
                .collect::<Vec<_>>(),
            [2, 2, 3]
        );
        backend.options.queues.read = true;
        assert_queue(&show(&mut backend, 1), 3, &[]);

        // New live policy and closed intake cannot reinterpret a decided key.
        protect(&backend, 1, 2, true);
        let held = selected_head(&backend);
        assert_eq!(invoke(&mut backend, LAND_REBASE, absent.clone()), landed);
        uncertain(&mut backend, LAND_SQUASH, absent.clone());
        uncertain(&mut backend, LAND_CANDIDATE, absent.clone());
        assert_eq!(selected_head(&backend), held);
        backend.close().unwrap();
        let mut backend = NodeTools {
            agent: None,
            maintenance: None,
            node: fgit_node::OneNode::open_existing(fixture.config()).unwrap(),
            options: fixture.options.clone(),
        };
        assert_eq!(invoke(&mut backend, LAND_REBASE, absent.clone()), landed);
        let recovered = invoke(
            &mut backend,
            "frankengit_transaction_outcome",
            fields([("idempotency_key", text("land-original-rebase"))]),
        );
        assert_eq!(
            recovered.object().unwrap()["tx_id"],
            landed.object().unwrap()["tx_id"]
        );
        let mut altered = absent;
        altered.insert("expected_policy_epoch".into(), text("3"));
        uncertain(&mut backend, LAND_REBASE, altered);
        assert_eq!(selected_head(&backend), held);
        assert_eq!(refs(&backend), expected_refs);
        backend.close().unwrap();
    }
}

#[test]
fn stale_rebase_guards_and_wrong_methods_cannot_move_the_queue_or_target() {
    for format in [GitHashAlgorithm::Sha1, GitHashAlgorithm::Sha256] {
        let fixture = Fixture::rebase_series(format);
        let mut backend = NodeTools::open(fixture.options.clone()).unwrap();
        invoke(
            &mut backend,
            ENQUEUE,
            fixture.command(ENQUEUE, 1, 0, 7, "enqueue-guarded-rebase"),
        );
        protect(&backend, 0, 1, false);
        let (offered, _) = prepare(&backend, &fixture, 2, "valid-rebase-after-refusals");
        let before = refs(&backend);
        for (field, replacement) in [
            ("expected_version", "2"),
            ("expected_pull_request_version", "2"),
            ("expected_policy_epoch", "3"),
        ] {
            let mut stale = offered.clone();
            stale.insert(field.into(), text(replacement));
            stale.insert("idempotency_key".into(), text(format!("stale-{field}")));
            let refused = invoke(&mut backend, LAND_REBASE, stale);
            assert_eq!(value(&refused, "outcome"), "refused");
            assert_eq!(refs(&backend), before);
            assert_queue(&show(&mut backend, 1), 1, &[7]);
        }
        for name in [LAND_CANDIDATE, LAND_SQUASH] {
            let mut wrong = offered.clone();
            wrong.insert("idempotency_key".into(), text(format!("wrong-{name}")));
            let refused = invoke(&mut backend, name, wrong);
            assert_eq!(value(&refused, "outcome"), "refused");
            assert_eq!(refs(&backend), before);
        }
        assert_eq!(
            value(&invoke(&mut backend, LAND_REBASE, offered), "outcome"),
            "committed"
        );
        assert_queue(&show(&mut backend, 1), 3, &[]);
        backend.close().unwrap();
    }
}

#[test]
fn rebase_requires_current_review_and_retains_the_original_refusal() {
    for format in [GitHashAlgorithm::Sha1, GitHashAlgorithm::Sha256] {
        let fixture = Fixture::rebase_series(format);
        let mut backend = NodeTools::open(fixture.options.clone()).unwrap();
        invoke(
            &mut backend,
            ENQUEUE,
            fixture.command(ENQUEUE, 1, 0, 7, "enqueue-reviewed-rebase"),
        );
        protect(&backend, 0, 1, true);
        let (offered, _) = prepare(&backend, &fixture, 2, "rebase-review-required");
        let before = refs(&backend);
        let refused = invoke(&mut backend, LAND_REBASE, offered.clone());
        assert_eq!(value(&refused, "outcome"), "refused");
        assert_eq!(value(&refused, "refusal_code"), "EvidenceMissing");
        assert_eq!(
            refused.object().unwrap()["refs_changed"],
            Value::Bool(false)
        );
        assert_eq!(refs(&backend), before);
        assert_queue(&show(&mut backend, 1), 1, &[7]);
        protect(&backend, 1, 2, false);
        let mut recovery = offered;
        recovery.remove("bundle_hex_chunks");
        assert_eq!(invoke(&mut backend, LAND_REBASE, recovery), refused);
        let (fresh, _) = prepare(&backend, &fixture, 3, "rebase-current-policy");
        assert_eq!(
            value(&invoke(&mut backend, LAND_REBASE, fresh), "outcome"),
            "committed"
        );
        assert_queue(&show(&mut backend, 1), 3, &[]);
        backend.close().unwrap();
    }
}
