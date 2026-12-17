//! The read-only MCP planner supplies the exact input to the independent queue publisher.
use super::*;

const CANDIDATE: &str = "frankengit_source_candidate";

#[test]
fn queue_bound_rebase_planning_inspection_and_landing_use_the_same_series() {
    for format in [GitHashAlgorithm::Sha1, GitHashAlgorithm::Sha256] {
        let fixture = Fixture::rebase_series(format);
        let mut backend = NodeTools::open(fixture.options.clone()).unwrap();
        invoke(
            &mut backend,
            ENQUEUE,
            fixture.command(ENQUEUE, 1, 0, 7, "enqueue-for-planner"),
        );
        candidate::protect(&backend, 0, 1, false);
        let held = selected_head(&backend);
        let args = fields([
            ("operation", text("prepare_queue_rebase")),
            ("queue_number", text("1")),
            ("expected_queue_version", text("1")),
            ("number", text("7")),
            ("expected_version", text("1")),
            ("source_reference", text("refs/heads/topic")),
            ("target_reference", text("refs/heads/main")),
            ("expected_source", text(fixture.source.to_string())),
            ("expected_target", text(fixture.target.to_string())),
            ("upstream", text(fixture.base.to_string())),
            ("profile", text("path-v1")),
            ("policy_epoch", text("2")),
            ("committer", text("Rebaser <rebaser@example.invalid>")),
            ("timestamp", text("3")),
            ("empty", text("stop")),
        ]);
        for (source, pulls, queue) in [
            (false, true, true),
            (true, false, true),
            (true, true, false),
        ] {
            backend.options.reads = backend.options.reads.with_source(source);
            backend.options.reads = backend.options.reads.with_pulls(pulls);
            backend.options.queues.read = queue;
            assert_eq!(
                backend.call(CANDIDATE, &args).unwrap_err().code,
                "tool_not_granted"
            );
        }
        backend.options.queues.read = true;
        backend.options.queues.write = false;
        backend.options.queues.land = false;
        let mut stale = args.clone();
        stale.insert("expected_queue_version".into(), text("2"));
        assert!(backend.call(CANDIDATE, &stale).is_err());
        let prepared = invoke(&mut backend, CANDIDATE, args);
        assert_eq!(value(&prepared, "type"), "queue_rebase_preparation");
        assert_eq!(value(&prepared, "publication_tool"), LAND_REBASE);
        assert_eq!(value(&prepared, "step_count"), "2");
        assert_eq!(value(&prepared, "queue_number"), "1");
        assert_eq!(value(&prepared, "expected_queue_version"), "1");
        let fields = prepared.object().unwrap();
        let inspect = fields["inspection_arguments"].object().unwrap().clone();
        let inspected = invoke(&mut backend, CANDIDATE, inspect);
        assert_eq!(
            value(&inspected, "candidate_commit"),
            value(&prepared, "candidate_commit")
        );
        let mut publish = fields["publication_arguments"].object().unwrap().clone();
        assert!(!publish.contains_key("idempotency_key"));
        assert_eq!(
            backend.call(LAND_REBASE, &publish).unwrap_err().code,
            "tool_not_granted"
        );
        assert_eq!(selected_head(&backend), held);
        backend.options.reads = backend.options.reads.with_source(false);
        backend.options.reads = backend.options.reads.with_pulls(false);
        backend.options.queues.read = false;
        backend.options.queues.land = true;
        publish.insert("idempotency_key".into(), text("land-mcp-prepared-rebase"));
        let landed = invoke(&mut backend, LAND_REBASE, publish);
        assert_eq!(value(&landed, "outcome"), "committed");
        assert_eq!(
            refs(&backend)[&reference("refs/heads/main")].to_string(),
            value(&prepared, "candidate_commit")
        );
        assert_eq!(
            refs(&backend)[&reference("refs/heads/topic")],
            fixture.source
        );
        backend.close().unwrap();
    }
}
