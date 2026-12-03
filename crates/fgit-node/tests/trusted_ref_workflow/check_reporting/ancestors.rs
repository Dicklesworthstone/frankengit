//! Ordered native execution keeps the original evidence and source policy
//! through partial publication, branch movement and restart.
use super::*;
use fgit_admission::merge::native::workflow_checks::WorkflowCheckSourcePolicy;
use fgit_node::{BundleRefMapping, LocalGitFetchUpdatePolicy};

const ANCESTOR: WorkflowCheckSourcePolicy = WorkflowCheckSourcePolicy::ReachableBranchAncestor;

macro_rules! ordered_poll {
    ($f:expr) => {{
        let node = $f.node();
        node.runtime()
            .block_on(node.poll_ordered_trusted_branch_workflows_in(
                &node.command_request_context(None),
                &reference(),
                b"ci",
                &$f.parent(),
                &[b"ci".to_vec()],
                WorkflowLimits::default(),
                None,
            ))
    }};
}
macro_rules! report_ancestor {
    ($f:expr, $observe:expr) => {{
        let node = $f.node();
        node.runtime().block_on(
            node.publish_trusted_ref_workflow_checks_with_source_policy_in(
                &node.command_request_context(None),
                &reference(),
                b"ci",
                &$f.parent(),
                publisher(),
                ANCESTOR,
                $observe,
            ),
        )
    }};
}

#[test]
fn ordered_ancestor_checks_resume_after_receipt_loss_and_keep_the_bound_policy() {
    for format in [GitHashAlgorithm::Sha1, GitHashAlgorithm::Sha256] {
        let mut f = Fixture::new(
            format,
            "push",
            "true\n  second:\n    runs-on: fgit-trusted-local\n    steps:\n      - run: true",
        );
        assert!(ordered_poll!(f).unwrap().dispatch().unwrap().succeeded());
        f.advance();
        let mut first = String::new();
        let interrupted = report_ancestor!(f, |line: &str| {
            if line.contains("workflow_check_set_decision") {
                first = line.to_owned();
                return Err("receiver disconnected".into());
            }
            Ok(())
        });
        assert_eq!(interrupted.committed, 1);
        assert_eq!(interrupted.refused, 0);
        assert!(interrupted.error.is_some());
        assert_eq!(interrupted.source_policy, ANCESTOR);
        f.reopen();
        let mut replay = Vec::new();
        let resumed = report_ancestor!(f, |line: &str| {
            replay.push(line.to_owned());
            Ok(())
        });
        assert!(resumed.error.is_none(), "{resumed:?}");
        assert_eq!((resumed.committed, resumed.refused), (2, 0));
        assert!(
            replay.contains(&first),
            "the first canonical decision must survive restart"
        );
        assert!(
            replay
                .iter()
                .any(|line| line.contains("\"source_policy\":\"reachable_branch_ancestor\""))
        );
        assert!(
            resumed
                .to_json()
                .contains("\"source_policy\":\"reachable_branch_ancestor\"")
        );
        assert_eq!(f.count(), "x");
        let published = head(&f);
        let repeated = report_ancestor!(f, |_: &str| panic!("reported event must not resubmit"));
        assert_eq!(repeated.previously_reported, 1);
        assert_eq!(repeated.committed, 0);
        assert_eq!(head(&f), published);
        let changed = report!(f, |_: &str| panic!(
            "a changed policy must fail before preparation"
        ));
        assert!(changed.error.unwrap().contains("publisher differs"));
        assert_eq!(head(&f), published);
        assert!(
            poll!(f)
                .unwrap_err()
                .to_string()
                .contains("requires ordered branch updates")
        );
        assert_eq!(f.count(), "x");
        assert!(ordered_poll!(f).unwrap().dispatch().unwrap().succeeded());
        assert_eq!(f.count(), "xx");
        let current = report_ancestor!(f, |_: &str| Ok(()));
        assert!(current.error.is_none(), "{current:?}");
        assert_eq!((current.committed, current.refused), (2, 0));
    }
}

fn force_away(f: &mut Fixture) {
    let source = f.root.join("source");
    let next = loose(&source, f.tip.algorithm(), GitObjectKind::Commit,
        format!("tree {}\nauthor Fixture <x@example.invalid> 3 +0000\ncommitter Fixture <x@example.invalid> 3 +0000\n\nunrelated\n", f.tree).as_bytes());
    for entry in fs::read_dir(source.join("refs/heads")).unwrap() {
        fs::remove_file(entry.unwrap().path()).unwrap();
    }
    fs::write(source.join("refs/heads/unrelated"), format!("{next}\n")).unwrap();
    fs::write(source.join("HEAD"), "ref: refs/heads/unrelated\n").unwrap();
    f.import(b"ancestor-force-import");
    let node = f.node();
    let update = node
        .runtime()
        .block_on(node.fetch_loose_git_directory_with_policy_durable_in(
            &node.command_request_context(None),
            &source,
            publisher(),
            b"ancestor-force-update",
            &[BundleRefMapping {
                source: RefName::try_new(b"refs/heads/unrelated").unwrap(),
                destination: reference(),
                expected_old: Some(f.tip),
            }],
            LocalGitFetchUpdatePolicy::AllowRewrites,
            None,
        ))
        .unwrap();
    assert_eq!(update.commands.len(), 1);
    assert!(
        update
            .commands
            .iter()
            .all(|command| matches!(command.terminal.outcome, DecisionOutcome::Committed { .. })),
        "{update:?}"
    );
    f.tip = next;
}

#[test]
fn force_push_preserves_the_original_decision_but_refuses_remaining_historical_checks() {
    for format in [GitHashAlgorithm::Sha1, GitHashAlgorithm::Sha256] {
        let mut f = Fixture::new(
            format,
            "push",
            "true\n  second:\n    runs-on: fgit-trusted-local\n    steps:\n      - run: true",
        );
        assert!(ordered_poll!(f).unwrap().dispatch().unwrap().succeeded());
        let mut original = String::new();
        let partial = report_ancestor!(f, |line: &str| {
            if line.contains("workflow_check_set_decision") {
                original = line.to_owned();
                return Err("lost canonical acknowledgement".into());
            }
            Ok(())
        });
        assert_eq!(partial.committed, 1);
        assert!(partial.error.is_some());
        force_away(&mut f);
        f.reopen();
        let mut replay = Vec::new();
        let recovered = report_ancestor!(f, |line: &str| {
            replay.push(line.to_owned());
            Ok(())
        });
        assert!(recovered.error.is_none(), "{recovered:?}");
        assert_eq!((recovered.committed, recovered.refused), (1, 1));
        assert!(replay.contains(&original));
        assert!(replay.iter().any(|line| line.contains("TargetRefMoved")));
        assert_eq!(f.count(), "x");
        let published = head(&f);
        let repeated = report_ancestor!(f, |_: &str| panic!(
            "original refusal must suppress only submission"
        ));
        assert_eq!(repeated.previously_reported, 1);
        assert_eq!(head(&f), published);
    }
}

#[test]
fn legacy_current_tip_reporter_cannot_be_upgraded_by_changing_the_flag() {
    let mut f = Fixture::new(GitHashAlgorithm::Sha256, "push", "true");
    assert!(poll!(f).unwrap().dispatch().unwrap().succeeded());
    assert_eq!(report!(f, |_: &str| Ok(())).committed, 1);
    f.advance();
    f.reopen();
    let before = head(&f);
    let refused = report_ancestor!(f, |_: &str| panic!("policy mismatch must preflight"));
    assert!(refused.error.unwrap().contains("publisher differs"));
    assert_eq!(head(&f), before);
    assert_eq!(f.count(), "x");
    // Failed opt-in cannot mutate the legacy execution mode either.
    assert!(poll!(f).unwrap().dispatch().unwrap().succeeded());
    assert_eq!(f.count(), "xx");
    assert_eq!(report!(f, |_: &str| Ok(())).committed, 1);
}
