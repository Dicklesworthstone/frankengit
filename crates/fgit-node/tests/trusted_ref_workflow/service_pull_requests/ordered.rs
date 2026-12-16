//! Ordered collection delivery uses the same native PR owners and publisher.
use super::*;
use fgit_admission::merge::native::workflow_checks::WorkflowCheckSourcePolicy;

fn advance_sources(f: &mut Fixture, numbers: &[u64], marker: &str) -> GitOid {
    let old = f.tip;
    let source = f.root.join("source");
    let format = old.algorithm();
    let workflow = format!(
        "name: collection-history\non: pull_request\njobs:\n  build:\n    runs-on: fgit-trusted-local\n    steps:\n      - run: printf {marker} >> '{}'\n",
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
    for number in numbers {
        f.update_ref(
            topic(*number),
            ExpectedOld::Exactly(old),
            f.tip,
            format!("ordered-collection-source-{number}-{marker}").as_bytes(),
        );
    }
    f.tip
}

fn refresh(f: &Fixture, number: u64, previous: u64, action: PullRequestAction, target_tip: GitOid) {
    let mut selected = data(f, number);
    selected.target_tip = target_tip;
    selected.body = "refresh after offline source changes".into();
    let command = PullRequestCommand {
        number: PullRequestNumber::try_new(number).unwrap(),
        expected_version: ExpectedVersion::Exactly(AggregateVersion::try_new(previous).unwrap()),
        action,
        data: selected,
    };
    let session = LoopbackReceiveSession::authenticated(
        PrincipalId::from_bytes([0xb3; 16]),
        IdempotencyKey::new(
            format!("ordered-collection-pr-{number}-{previous}-{action:?}").into_bytes(),
        )
        .unwrap(),
    );
    let node = f.node();
    let (_, result) = node
        .runtime()
        .block_on(node.admit_pull_request_durable_in(
            &node.command_request_context(None),
            &session,
            &command,
            Default::default(),
        ))
        .unwrap();
    assert!(
        matches!(result.outcome, DecisionOutcome::Committed { .. }),
        "{result:?}"
    );
}

fn event_for(f: &Fixture, number: u64, commit: GitOid) -> PathBuf {
    let selected: Vec<_> = events(f)
        .into_iter()
        .filter(|path| {
            let metadata = fs::read_to_string(path.join("event.json")).unwrap();
            metadata.contains(&format!("\"number\":\"{number}\""))
                && metadata.contains(&format!("\"commit\":\"{commit}\""))
        })
        .collect();
    assert_eq!(selected.len(), 1);
    selected.into_iter().next().unwrap()
}

#[test]
fn ordered_collection_replays_each_original_tree_and_recovers_closed_member_publication() {
    for format in [GitHashAlgorithm::Sha1, GitHashAlgorithm::Sha256] {
        let mut f = setup(format, "true");
        let target_tip = f.tip;
        open(&f, 2);
        open(&f, 9);
        let watch = config(&f, 4)
            .with_ordered_branch_updates()
            .with_ancestor_checks();
        let running = Running::start(&f, watch.clone());
        wait_for(&f, || reported(&f) == 2);
        let initial = running.stop();
        assert_eq!(initial.dispatched, 2);
        assert_eq!(
            initial.source_policy,
            WorkflowCheckSourcePolicy::ReachableBranchAncestor
        );
        assert_eq!(initial.checks_committed, 2);
        assert_eq!(f.count(), "xx");
        let original_inventory = inventory(&f);
        assert_eq!(&original_inventory[..8], b"FGPRCOL2");

        let first = advance_sources(&mut f, &[2, 9], "1");
        let second = advance_sources(&mut f, &[2, 9], "2");
        refresh(&f, 2, 1, PullRequestAction::Update, target_tip);
        refresh(&f, 9, 1, PullRequestAction::Update, target_tip);
        f.reopen();
        let running = Running::start(&f, watch.clone());
        wait_for(&f, || reported(&f) == 6);
        let caught = running.stop();
        assert_eq!(caught.dispatched, 4);
        assert_eq!(
            caught.source_policy,
            WorkflowCheckSourcePolicy::ReachableBranchAncestor
        );
        assert_eq!(caught.checks_committed, 4);
        assert_eq!(caught.checks_refused, 0);
        assert!(!caught.non_green());
        assert!(!caught.requires_reconciliation());
        assert!(caught.node_closed());
        assert_eq!(
            f.count(),
            "xx1122",
            "round-robin members must retain source order"
        );
        assert_eq!(inventory(&f), original_inventory);

        for number in [2, 9] {
            let historical = event_for(&f, number, first);
            let metadata = fs::read_to_string(historical.join("event.json")).unwrap();
            assert!(metadata.contains("ordered-canonical-pull-request-head-v1"));
            assert!(metadata.contains("\"version\":\"2\""));
            assert!(metadata.contains(&format!("\"recorded_source_commit\":\"{second}\"")));
            assert!(metadata.contains(&format!("\"observed_ref_tip\":\"{second}\"")));
            assert!(event_for(&f, number, second).join("reported").is_file());
        }

        let historical = event_for(&f, 2, first);
        let settled = fs::read(historical.join("settled")).unwrap();
        let reported = fs::read(historical.join("reported")).unwrap();
        fs::remove_file(historical.join("settled")).unwrap();
        fs::remove_file(historical.join("reported")).unwrap();
        refresh(&f, 2, 2, PullRequestAction::Close, target_tip);
        f.reopen();
        let recovered = initialize(&f, watch.clone());
        assert_eq!(recovered.dispatched, 0);
        assert_eq!(
            recovered.source_policy,
            WorkflowCheckSourcePolicy::ReachableBranchAncestor
        );
        assert_eq!(recovered.checks_committed, 1);
        assert_eq!(recovered.checks_refused, 0);
        assert_eq!(fs::read(historical.join("settled")).unwrap(), settled);
        assert_eq!(fs::read(historical.join("reported")).unwrap(), reported);
        assert_eq!(f.count(), "xx1122");
        assert_eq!(inventory(&f), original_inventory);
        assert_eq!(initialize(&f, watch).checks_committed, 0);
        assert_eq!(f.count(), "xx1122");
    }
}

#[test]
fn ordered_empty_collection_refuses_mode_and_source_policy_changes_before_readiness() {
    for format in [GitHashAlgorithm::Sha1, GitHashAlgorithm::Sha256] {
        let mut f = setup(format, "true");
        let target_tip = f.tip;
        let latest = config(&f, 4);
        let ordered = latest.clone().with_ordered_branch_updates();
        let historical = ordered.clone().with_ancestor_checks();
        let empty = initialize(&f, historical.clone());
        assert_eq!(empty.dispatched, 0);
        assert_eq!(
            empty.source_policy,
            WorkflowCheckSourcePolicy::ReachableBranchAncestor
        );
        let original = inventory(&f);
        assert!(refused_before_ready(&f, latest).contains("requires ordered branch updates"));
        assert!(refused_before_ready(&f, ordered).contains("reporting identity"));
        assert_eq!(inventory(&f), original);
        assert_eq!(initialize(&f, historical.clone()).dispatched, 0);
        assert_eq!(f.count(), "");

        // A newly discovered member establishes its own latest baseline,
        // even when this empty collection already owns ordered delivery.
        open(&f, 2);
        advance_sources(&mut f, &[2], "1");
        let baseline = advance_sources(&mut f, &[2], "2");
        refresh(&f, 2, 1, PullRequestAction::Update, target_tip);
        f.reopen();
        let running = Running::start(&f, historical.clone());
        wait_for(&f, || reported(&f) == 1);
        let discovered = running.stop();
        assert_eq!(discovered.dispatched, 1);
        assert_eq!(discovered.checks_committed, 1);
        assert_eq!(discovered.checks_refused, 0);
        assert_eq!(
            f.count(),
            "2",
            "history before first custody must not execute"
        );
        assert_eq!(events(&f), vec![event_for(&f, 2, baseline)]);

        let first = advance_sources(&mut f, &[2], "3");
        let second = advance_sources(&mut f, &[2], "4");
        refresh(&f, 2, 2, PullRequestAction::Update, target_tip);
        f.reopen();
        let running = Running::start(&f, historical);
        wait_for(&f, || reported(&f) == 3);
        let caught = running.stop();
        assert_eq!(caught.dispatched, 2);
        assert_eq!(caught.checks_committed, 2);
        assert_eq!(caught.checks_refused, 0);
        assert!(!caught.requires_reconciliation());
        assert_eq!(f.count(), "234");
        assert!(event_for(&f, 2, first).join("reported").is_file());
        assert!(event_for(&f, 2, second).join("reported").is_file());
        assert_eq!(events(&f).len(), 3);
    }
}

#[test]
fn existing_collection_upgrades_order_without_rebinding_its_current_tip_publisher() {
    for format in [GitHashAlgorithm::Sha1, GitHashAlgorithm::Sha256] {
        let mut f = setup(format, "true");
        let target_tip = f.tip;
        open(&f, 2);
        let latest = config(&f, 2);
        let running = Running::start(&f, latest.clone());
        wait_for(&f, || reported(&f) == 1);
        assert_eq!(running.stop().dispatched, 1);
        let original_event = event_for(&f, 2, f.tip);
        let original_metadata = fs::read(original_event.join("event.json")).unwrap();
        let original_inventory = inventory(&f);
        assert_eq!(&original_inventory[..8], b"FGPRCOL1");
        let first = advance_sources(&mut f, &[2], "1");
        let second = advance_sources(&mut f, &[2], "2");
        refresh(&f, 2, 1, PullRequestAction::Update, target_tip);
        let ordered = latest.clone().with_ordered_branch_updates();
        assert!(
            refused_before_ready(&f, ordered.clone().with_ancestor_checks(),)
                .contains("reporting identity")
        );
        assert_eq!(inventory(&f), original_inventory);
        assert_eq!(f.count(), "x");

        let running = Running::start(&f, ordered.clone());
        wait_for(&f, || reported(&f) == 3);
        let caught = running.stop();
        assert_eq!(caught.dispatched, 2);
        assert_eq!(caught.source_policy, WorkflowCheckSourcePolicy::CurrentTip);
        assert_eq!(
            caught.checks_refused, 1,
            "existing current-tip policy must remain in force"
        );
        assert_eq!(caught.checks_committed, 1);
        assert!(caught.non_green());
        assert!(!caught.requires_reconciliation());
        assert_eq!(f.count(), "x12");
        assert!(event_for(&f, 2, first).join("reported").is_file());
        assert!(event_for(&f, 2, second).join("reported").is_file());
        assert_eq!(
            fs::read(original_event.join("event.json")).unwrap(),
            original_metadata
        );
        assert_eq!(&inventory(&f)[..8], b"FGPRCOL2");
        assert!(refused_before_ready(&f, latest).contains("requires ordered branch updates"));
        assert_eq!(initialize(&f, ordered).dispatched, 0);
        assert_eq!(f.count(), "x12");
    }
}
