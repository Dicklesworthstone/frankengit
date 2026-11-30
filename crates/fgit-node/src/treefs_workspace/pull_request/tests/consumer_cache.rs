//! Native PR consumers share verified coordinates without sharing authority,
//! disclosure decisions, output pages, or success before a complete operation.

use super::*;
use crate::aggregate_history::HistoryKind;
use fgit_forge::event::review::ReviewSubject;
use fgit_forge::pull_request_search::{PullRequestQuery, SearchRequest};
use fgit_forge::review::{ReviewOptions, ReviewSelection};
use std::sync::Arc;

fn immutable_reads(node: &OneNode) -> u64 {
    let stats = node.authority.body_cache_stats();
    stats.hits + stats.misses
}

fn search(
    node: &OneNode,
    query: &PullRequestQuery,
    head: Option<RepositoryAuthorityHeadId>,
) -> PullRequestSearchPage {
    let request = node.request_context();
    node.runtime()
        .block_on(node.search_pull_requests_in(
            &request,
            &RefVisibility::new(),
            &query.clone().compile().unwrap(),
            SearchRequest {
                after: 0,
                limit: 100,
                max_scan: 100,
                expected_head: head,
            },
        ))
        .unwrap()
}

fn reopen(config: NodeConfig) -> OneNode {
    let mut node = OneNode::open_existing(config).unwrap();
    let generation = node
        .runtime()
        .block_on(node.authenticate_authority_head())
        .unwrap()
        .receipt()
        .generation();
    node.bring_into_service(generation).unwrap();
    node
}

#[test]
fn exact_basis_pr_reader_reuses_verified_payload_coordinates_and_preserves_the_replay_oracle() {
    for format in [GitHashAlgorithm::Sha1, GitHashAlgorithm::Sha256] {
        let scratch = Scratch::new();
        let node = node(&scratch, format);
        let fixture = fixture(&node, &scratch, format);
        for number in 1..=8 {
            accepted(apply(
                &node,
                &command(&fixture, number),
                &format!("consumer-open-{number}"),
            ));
        }
        let selected = snapshot(&node);
        let request = node.request_context();
        let expected = node
            .runtime()
            .block_on(fgit_admission::merge::native::pull_request::read_page_at(
                &node.authority,
                request.authority(),
                selected.basis(),
                0,
                1,
                &|_, _| true,
                &|| false,
            ))
            .unwrap();
        let before = immutable_reads(&node);
        let (cold, index) = node
            .runtime()
            .block_on(node.read_pull_request_page_at_in(
                &request,
                selected.basis(),
                0,
                1,
                &[],
                &|_, _| true,
            ))
            .unwrap();
        let cold_reads = immutable_reads(&node) - before;
        assert_eq!(cold, expected);
        let index = index.expect("cold complete replay can retain coordinates");
        assert!(index.retained_bytes() <= node.aggregate_history_index_cache().index_budget(&node));
        assert_eq!(node.aggregate_history_index_cache().test_builds(), 0);
        node.retain_pull_request_history_in(&request, Some(index));
        assert_eq!(node.aggregate_history_index_cache().test_builds(), 1);

        let warm_request = node.request_context();
        let before = immutable_reads(&node);
        let (warm, index) = node
            .runtime()
            .block_on(node.read_pull_request_page_at_in(
                &warm_request,
                selected.basis(),
                0,
                1,
                &[],
                &|_, _| true,
            ))
            .unwrap();
        let warm_reads = immutable_reads(&node) - before;
        assert_eq!(warm, expected);
        assert!(
            index.is_none(),
            "same-head reuse does not rebuild coordinates"
        );
        assert!(
            warm_reads < cold_reads,
            "warm {warm_reads} immutable reads must avoid unrelated cold payload reads {cold_reads}"
        );
        // A warmed index does not create a fresh request budget. An expired
        // original context must stop before even an immutable-body lookup.
        let expired = node.session_request_context_with_timeout(std::time::Duration::ZERO);
        let before = immutable_reads(&node);
        assert!(
            node.runtime()
                .block_on(node.read_pull_request_page_at_in(
                    &expired,
                    selected.basis(),
                    0,
                    1,
                    &[],
                    &|_, _| true,
                ))
                .is_err()
        );
        assert_eq!(immutable_reads(&node), before);
        assert_eq!(node.aggregate_history_index_cache().test_builds(), 1);
        assert_eq!(snapshot(&node).basis().id(), selected.basis().id());
        node.shutdown().unwrap();
    }
}

#[test]
fn search_builds_and_extends_coordinates_without_moving_pinned_results_or_disclosing_hidden_prs() {
    for format in [GitHashAlgorithm::Sha1, GitHashAlgorithm::Sha256] {
        let scratch = Scratch::new();
        let node = node(&scratch, format);
        let fixture = fixture(&node, &scratch, format);
        for number in [1, 2] {
            accepted(apply(
                &node,
                &command(&fixture, number),
                &format!("consumer-search-open-{number}"),
            ));
        }
        let query = PullRequestQuery::default();
        let old = search(&node, &query, None);
        let cache = node.aggregate_history_index_cache();
        assert_eq!(old.pull_requests.len(), 2);
        assert_eq!(cache.test_builds(), 1);
        assert_eq!(search(&node, &query, Some(old.source_head)), old);
        assert_eq!(cache.test_builds(), 1);

        let mut update = command(&fixture, 2);
        update.action = PullRequestAction::Update;
        update.expected_version = ExpectedVersion::Exactly(AggregateVersion::FIRST);
        update.data.title = "Updated while search is active".into();
        accepted(apply(&node, &update, "consumer-search-update"));
        let changed = search(&node, &query, None);
        assert_ne!(changed.source_head, old.source_head);
        assert_eq!(
            changed.pull_requests[1].data.as_ref().unwrap().title,
            update.data.title
        );
        assert_eq!(cache.test_builds(), 2);
        let retained = cache
            .lookup(&node, HistoryKind::PullRequests, changed.source_head)
            .unwrap();
        assert_eq!(search(&node, &query, Some(old.source_head)), old);
        assert_eq!(
            cache.test_builds(),
            2,
            "old pages cannot evict the new head"
        );

        let compiled = query.clone().compile().unwrap();
        let parameters = SearchRequest {
            after: 0,
            limit: 100,
            max_scan: 100,
            expected_head: Some(changed.source_head),
        };
        let mut hidden = RefVisibility::new();
        hidden
            .push_rule(source_ref().as_bytes(), &Default::default())
            .unwrap();
        let request = node.request_context();
        let hidden_page = node
            .runtime()
            .block_on(node.search_pull_requests_in(&request, &hidden, &compiled, parameters))
            .unwrap();
        assert!(hidden_page.pull_requests.is_empty());
        assert_eq!(hidden_page.scanned, 0);
        let cancelled = node.request_context();
        cancelled.authority().cancel();
        assert!(
            node.runtime()
                .block_on(node.search_pull_requests_in(
                    &cancelled,
                    &RefVisibility::new(),
                    &compiled,
                    parameters,
                ))
                .is_err()
        );
        assert!(Arc::ptr_eq(
            &retained,
            &cache
                .lookup(&node, HistoryKind::PullRequests, changed.source_head)
                .unwrap()
        ));
        let config = node
            .service_config
            .clone()
            .with_aggregate_history_index_cache_bytes(0);
        node.shutdown().unwrap();
        let scalar = reopen(config);
        assert_eq!(search(&scalar, &query, None), changed);
        assert_eq!(search(&scalar, &query, Some(old.source_head)), old);
        assert_eq!(scalar.aggregate_history_index_cache().test_builds(), 0);
        scalar.shutdown().unwrap();
    }
}

#[test]
fn review_retains_coordinates_only_after_exact_version_and_comparison_succeed() {
    for format in [GitHashAlgorithm::Sha1, GitHashAlgorithm::Sha256] {
        let scratch = Scratch::new();
        let node = node(&scratch, format);
        let fixture = fixture(&node, &scratch, format);
        accepted(apply(&node, &command(&fixture, 1), "consumer-review-open"));
        let head = snapshot(&node).basis().id();
        let request = node.request_context();
        let stale = ReviewSelection::PullRequest {
            number: PullRequestNumber::FIRST,
            expected_version: Some(AggregateVersion::try_new(2).unwrap()),
        };
        let refused = node
            .runtime()
            .block_on(node.review_source_in(
                &request,
                &stale,
                &RefVisibility::new(),
                Some(head),
                &ReviewOptions::default(),
            ))
            .unwrap_err();
        assert!(refused.is_version_moved());
        assert_eq!(node.aggregate_history_index_cache().test_builds(), 0);

        let selection = ReviewSelection::PullRequest {
            number: PullRequestNumber::FIRST,
            expected_version: Some(AggregateVersion::FIRST),
        };
        let expected = node
            .runtime()
            .block_on(node.review_source_in(
                &node.request_context(),
                &selection,
                &RefVisibility::new(),
                Some(head),
                &ReviewOptions::default(),
            ))
            .unwrap();
        assert_eq!(node.aggregate_history_index_cache().test_builds(), 1);
        assert_eq!(
            node.runtime()
                .block_on(node.review_source_in(
                    &node.request_context(),
                    &selection,
                    &RefVisibility::new(),
                    Some(head),
                    &ReviewOptions::default(),
                ))
                .unwrap(),
            expected
        );
        assert_eq!(node.aggregate_history_index_cache().test_builds(), 1);
        assert_eq!(snapshot(&node).basis().id(), head);
        let config = node
            .service_config
            .clone()
            .with_aggregate_history_index_cache_bytes(0);
        node.shutdown().unwrap();
        let scalar = reopen(config);
        assert_eq!(
            scalar
                .runtime()
                .block_on(scalar.review_source_in(
                    &scalar.request_context(),
                    &selection,
                    &RefVisibility::new(),
                    Some(head),
                    &ReviewOptions::default(),
                ))
                .unwrap(),
            expected
        );
        scalar.shutdown().unwrap();
    }
}

#[test]
fn candidate_validation_reuses_existing_coordinates_without_installing_partial_work() {
    for format in [GitHashAlgorithm::Sha1, GitHashAlgorithm::Sha256] {
        let scratch = Scratch::new();
        let node = node(&scratch, format);
        let fixture = fixture(&node, &scratch, format);
        for number in 1..=8 {
            accepted(apply(
                &node,
                &command(&fixture, number),
                &format!("consumer-validation-open-{number}"),
            ));
        }
        let selected = snapshot(&node);
        let subject = ReviewSubject {
            pull_request: PullRequestNumber::FIRST,
            pull_request_version: AggregateVersion::FIRST,
            source_ref: source_ref(),
            target_ref: target(),
            source_tip: fixture.data.source_tip,
            target_tip: fixture.data.target_tip,
            policy_epoch: selected.basis().body().policy_epoch,
        };
        let before = immutable_reads(&node);
        let cold = node
            .runtime()
            .block_on(node.validate_pull_request_preparation_in(
                &node.request_context(),
                &subject,
                &RefVisibility::new(),
            ))
            .unwrap();
        let cold_reads = immutable_reads(&node) - before;
        assert_eq!(cold, selected.basis().id());
        assert_eq!(node.aggregate_history_index_cache().test_builds(), 0);
        page(&node, 0, 100, Some(cold)).unwrap();
        assert_eq!(node.aggregate_history_index_cache().test_builds(), 1);
        let before = immutable_reads(&node);
        let warm = node
            .runtime()
            .block_on(node.validate_pull_request_preparation_in(
                &node.request_context(),
                &subject,
                &RefVisibility::new(),
            ))
            .unwrap();
        let warm_reads = immutable_reads(&node) - before;
        assert_eq!(warm, cold);
        assert!(warm_reads < cold_reads, "{warm_reads} vs {cold_reads}");
        assert_eq!(node.aggregate_history_index_cache().test_builds(), 1);

        let mut stale = subject;
        stale.pull_request_version = AggregateVersion::try_new(2).unwrap();
        assert!(matches!(
            node.runtime()
                .block_on(node.validate_pull_request_preparation_in(
                    &node.request_context(),
                    &stale,
                    &RefVisibility::new(),
                )),
            Err(crate::NodeWorkspaceRefusal::StaleWorkspaceBase)
        ));
        assert_eq!(node.aggregate_history_index_cache().test_builds(), 1);
        node.shutdown().unwrap();
    }
}

#[test]
fn cancellation_after_a_valid_page_discards_its_uninstalled_coordinates() {
    for format in [GitHashAlgorithm::Sha1, GitHashAlgorithm::Sha256] {
        let scratch = Scratch::new();
        let node = node(&scratch, format);
        let fixture = fixture(&node, &scratch, format);
        accepted(apply(&node, &command(&fixture, 1), "consumer-pending-open"));
        let selected = snapshot(&node);
        let request = node.request_context();
        let (expected, index) = node
            .runtime()
            .block_on(node.read_pull_request_page_at_in(
                &request,
                selected.basis(),
                0,
                100,
                &[],
                &|_, _| true,
            ))
            .unwrap();
        assert!(index.is_some());
        assert_eq!(node.aggregate_history_index_cache().test_builds(), 0);
        request.authority().cancel();
        node.retain_pull_request_history_in(&request, index);
        assert_eq!(node.aggregate_history_index_cache().test_builds(), 0);
        assert_eq!(page(&node, 0, 100, None).unwrap(), expected);
        assert_eq!(node.aggregate_history_index_cache().test_builds(), 1);
        node.shutdown().unwrap();
    }
}

#[test]
fn zero_or_insufficient_optional_custody_preserves_native_search_results() {
    for format in [GitHashAlgorithm::Sha1, GitHashAlgorithm::Sha256] {
        for bytes in [0, 1] {
            let scratch = Scratch::new();
            let (mut node, _) = OneNode::init(
                scratch
                    .config(format)
                    .with_aggregate_history_index_cache_bytes(bytes),
            )
            .unwrap();
            node.bring_into_service(HeadGeneration::FIRST).unwrap();
            let fixture = fixture(&node, &scratch, format);
            accepted(apply(&node, &command(&fixture, 1), "consumer-budget-open"));
            let selected = snapshot(&node);
            let request = node.request_context();
            let (expected, index) = node
                .runtime()
                .block_on(node.read_pull_request_page_at_in(
                    &request,
                    selected.basis(),
                    0,
                    100,
                    &[],
                    &|_, _| true,
                ))
                .unwrap();
            assert!(index.is_none());
            let found = search(&node, &PullRequestQuery::default(), None);
            assert_eq!(found.pull_requests, expected.pull_requests);
            assert_eq!(found.source_head, selected.basis().id());
            assert_eq!(node.aggregate_history_index_cache().test_builds(), 0);
            node.shutdown().unwrap();
        }
    }
}
