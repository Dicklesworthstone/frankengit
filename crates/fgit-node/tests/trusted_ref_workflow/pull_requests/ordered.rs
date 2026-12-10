//! Actual PR source history, executable original trees and retained recovery.
use super::*;
use fgit_node::{BundleRefMapping, LocalGitFetchUpdatePolicy};

macro_rules! ordered_pr_poll {
    ($f:expr) => {{
        let node = $f.node();
        node.runtime()
            .block_on(node.poll_ordered_trusted_pull_request_workflows_in(
                &node.command_request_context(None),
                &reference(),
                7,
                b"ci",
                &$f.parent(),
                &[b"ci".to_vec()],
                Default::default(),
                None,
            ))
    }};
}

fn advance_with_effect(f: &mut Fixture, effect: &str) -> GitOid {
    let source = f.root.join("source");
    let format = f.tip.algorithm();
    let workflow = format!(
        "name: native-watch\non: pull_request\njobs:\n  build:\n    runs-on: fgit-trusted-local\n    steps:\n      - run: printf {effect} >> '{}'\n",
        f.root.join("effects").display()
    );
    let blob = loose(&source, format, GitObjectKind::Blob, workflow.as_bytes());
    let directory = loose(
        &source,
        format,
        GitObjectKind::Tree,
        &[b"100644 build.yml\0".as_slice(), blob.as_bytes()].concat(),
    );
    f.tree = loose(
        &source,
        format,
        GitObjectKind::Tree,
        &[b"40000 ci\0".as_slice(), directory.as_bytes()].concat(),
    );
    f.advance();
    f.tip
}

#[test]
fn ordered_pr_replays_original_trees_across_metadata_refresh_and_lost_settlement() {
    for format in [GitHashAlgorithm::Sha1, GitHashAlgorithm::Sha256] {
        let (mut f, mut data) = setup(format, "true");
        transition(&f, 7, 0, PullRequestAction::Open, &data);
        assert!(ordered_pr_poll!(f).unwrap().dispatch().unwrap().succeeded());
        let first = advance_with_effect(&mut f, "1");
        let second = advance_with_effect(&mut f, "2");
        f.update_ref(
            target(),
            ExpectedOld::Exactly(data.target_tip),
            first,
            b"ordered-pr-target-advanced",
        );
        data.source_tip = second;
        data.target_tip = first;
        transition(&f, 7, 1, PullRequestAction::Update, &data);
        f.reopen();

        let historical = ordered_pr_poll!(f).unwrap();
        let dispatch = historical.dispatch().unwrap();
        assert!(dispatch.succeeded());
        assert_eq!(dispatch.runs()[0].executed_commit(), first);
        assert_eq!(f.count(), "x1", "the first original tree must run first");
        assert!(
            historical
                .to_json()
                .contains("ordered-canonical-pull-request-head-v1")
        );
        assert!(historical.to_json().contains("\"version\":\"2\""));
        assert!(
            historical
                .to_json()
                .contains(&format!("\"observed_ref_tip\":\"{second}\""))
        );
        let event = dispatch.run_directory.parent().unwrap().to_path_buf();
        let settled = fs::read(event.join("settled")).unwrap();
        fs::remove_file(event.join("settled")).unwrap();
        f.reopen();

        let current = ordered_pr_poll!(f).unwrap();
        assert_eq!(
            current.dispatch().unwrap().runs()[0].executed_commit(),
            second
        );
        assert_eq!(fs::read(event.join("settled")).unwrap(), settled);
        assert_eq!(
            f.count(),
            "x12",
            "handoff recovery must not repeat the first script"
        );
        f.reopen();
        assert_eq!(ordered_pr_poll!(f).unwrap().state(), "previously_settled");
        assert_eq!(f.count(), "x12");

        // Metadata invalidation retains the existing current-head behavior;
        // it cannot erase or reexecute the source transitions already settled.
        data.body = "updated current review metadata".into();
        transition(&f, 7, 2, PullRequestAction::Update, &data);
        let refreshed = ordered_pr_poll!(f).unwrap();
        assert_eq!(
            refreshed.dispatch().unwrap().runs()[0].executed_commit(),
            second
        );
        assert_eq!(f.count(), "x122");
        assert_eq!(ordered_pr_poll!(f).unwrap().state(), "previously_settled");
    }
}

#[test]
fn ordered_pr_upgrade_preserves_original_events_and_rejects_latest_only_restart() {
    for format in [GitHashAlgorithm::Sha1, GitHashAlgorithm::Sha256] {
        let (mut f, data) = setup(format, "true");
        transition(&f, 7, 0, PullRequestAction::Open, &data);
        let original = pr_poll!(f, 7).unwrap();
        let original_event = original.dispatch().unwrap().run_directory.parent().unwrap();
        let original_bytes = fs::read(original_event.join("event.json")).unwrap();
        let original_path = original_event.join("event.json");
        let first = advance_with_effect(&mut f, "1");
        let second = advance_with_effect(&mut f, "2");
        let resumed = ordered_pr_poll!(f).unwrap();
        assert_eq!(
            resumed.dispatch().unwrap().runs()[0].executed_commit(),
            first
        );
        assert_eq!(fs::read(&original_path).unwrap(), original_bytes);
        f.reopen();
        assert!(
            pr_poll!(f, 7)
                .unwrap_err()
                .to_string()
                .contains("requires ordered branch updates")
        );
        assert_eq!(f.count(), "x1");

        let node = f.node();
        let request = node.command_request_context(None);
        request.cancel();
        let stopped = node
            .runtime()
            .block_on(node.poll_ordered_trusted_pull_request_workflows_in(
                &request,
                &reference(),
                7,
                b"ci",
                &f.parent(),
                &[b"ci".to_vec()],
                Default::default(),
                None,
            ))
            .unwrap();
        assert!(stopped.stopped_before_reservation());
        assert!(stopped.dispatch().is_none());
        assert_eq!(f.count(), "x1");
        let resumed = ordered_pr_poll!(f).unwrap();
        assert_eq!(
            resumed.dispatch().unwrap().runs()[0].executed_commit(),
            second
        );
        assert_eq!(f.count(), "x12");
    }
}

#[test]
fn changed_original_pr_metadata_cannot_forge_the_ordered_source_cursor() {
    for format in [GitHashAlgorithm::Sha1, GitHashAlgorithm::Sha256] {
        let (mut f, data) = setup(format, "true");
        transition(&f, 7, 0, PullRequestAction::Open, &data);
        let original = ordered_pr_poll!(f).unwrap();
        let path = original
            .dispatch()
            .unwrap()
            .run_directory
            .parent()
            .unwrap()
            .join("event.json");
        let bytes = fs::read_to_string(&path).unwrap();
        advance_with_effect(&mut f, "1");
        let changed = bytes.replace("\"version\":\"1\"", "\"version\":\"2\"");
        assert_ne!(changed, bytes);
        fs::write(&path, changed).unwrap();
        f.reopen();
        assert!(
            ordered_pr_poll!(f)
                .unwrap_err()
                .to_string()
                .contains("settlement event identity differs")
        );
        assert_eq!(f.count(), "x");
        fs::write(&path, bytes).unwrap();
        assert!(ordered_pr_poll!(f).unwrap().dispatch().unwrap().succeeded());
        assert_eq!(f.count(), "x1");
    }
}

/// Move the PR source branch from `old` to `new`, including non-fast-forward
/// rewinds. Native branch transactions never force
/// (docs/NATIVE_BRANCH_TRANSACTIONS.md: updates fast-forward, no force option),
/// so a rewrite goes through the explicit mapped-fetch rewrite policy with an
/// exact expected old value, as check_reporting/ancestors.rs `force_away` does.
fn rewrite_source(f: &Fixture, old: GitOid, new: GitOid, key: &[u8]) {
    let source = f.root.join("source");
    for entry in fs::read_dir(source.join("refs/heads")).unwrap() {
        fs::remove_file(entry.unwrap().path()).unwrap();
    }
    let branch = format!("rewrite-{new}");
    fs::write(source.join("HEAD"), format!("ref: refs/heads/{branch}\n")).unwrap();
    fs::write(source.join("refs/heads").join(&branch), format!("{new}\n")).unwrap();
    let node = f.node();
    let result = node
        .runtime()
        .block_on(node.fetch_loose_git_directory_with_policy_durable_in(
            &node.command_request_context(None),
            &source,
            PrincipalId::from_bytes([0xb3; 16]),
            key,
            &[BundleRefMapping {
                source: RefName::try_new(format!("refs/heads/{branch}").as_bytes()).unwrap(),
                destination: reference(),
                expected_old: Some(old),
            }],
            LocalGitFetchUpdatePolicy::AllowRewrites,
            None,
        ))
        .unwrap();
    assert_eq!(result.commands.len(), 1, "{result:?}");
    assert!(
        result.commands.iter().all(|command| {
            matches!(command.terminal.outcome, DecisionOutcome::Committed { .. })
        }),
        "{result:?}"
    );
}

#[test]
fn ordered_pr_refuses_unreachable_pending_source_then_resumes_original_batch_order() {
    for format in [GitHashAlgorithm::Sha1, GitHashAlgorithm::Sha256] {
        let (mut f, data) = setup(format, "true");
        let base = f.tip;
        transition(&f, 7, 0, PullRequestAction::Open, &data);
        ordered_pr_poll!(f).unwrap();
        let first = advance_with_effect(&mut f, "1");
        let second = advance_with_effect(&mut f, "2");
        rewrite_source(&f, second, base, b"ordered-pr-force-back");
        f.reopen();
        assert!(ordered_pr_poll!(f).is_err());
        assert_eq!(
            f.count(),
            "x",
            "unreachable history must not acquire execution"
        );
        rewrite_source(&f, base, second, b"ordered-pr-restore-reachability");
        for expected in [first, second, base, second] {
            let poll = ordered_pr_poll!(f).unwrap();
            assert_eq!(
                poll.dispatch().unwrap().runs()[0].executed_commit(),
                expected
            );
        }
        assert_eq!(f.count(), "x12x2");
        assert_eq!(ordered_pr_poll!(f).unwrap().state(), "previously_settled");
    }
}
