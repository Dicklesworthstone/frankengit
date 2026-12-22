#![forbid(unsafe_code)]
//! Real native ref-history reads without compiling the node's entire lib-test suite.
#[path = "ref_history/support.rs"]
mod support;

use fgit_admission::{AdmissionContext, AdmissionLimits};
use fgit_authority::IdempotencyKey;
use fgit_node::OneNode;
use fgit_node::ref_history::{
    MAX_HISTORY_EDGES, RefHistoryBound, RefHistoryLimits, RefHistoryQuery, RefHistoryRefusal,
};
use fgit_types::{
    DecisionOutcome, DecisionSequence, GitHashAlgorithm, GitOid, RefName, RootLayoutVersion,
};
use support::*;

#[test]
fn native_create_advance_delete_pages_rebuild_exactly_after_reopen() {
    for format in [GitHashAlgorithm::Sha1, GitHashAlgorithm::Sha256] {
        for layout in [
            RootLayoutVersion::LegacyWholeBody,
            RootLayoutVersion::AuthorityBoundObjectClosureMerkleV2,
        ] {
            let scratch = Scratch::new();
            let (node, base, child, _) = fixture_with_layout(&scratch, format, layout);
            let name = reference("refs/heads/topic");
            assert!(
                read(&node, &name, RefHistoryQuery::default())
                    .unwrap()
                    .entries
                    .is_empty()
            );
            let created = accepted(apply(&node, &[create("refs/heads/topic", base)], "create"));
            // Identity commits are not ref changes.
            accepted(apply(
                &node,
                &[update("refs/heads/topic", base, base)],
                "identity",
            ));
            let advanced = accepted(apply(
                &node,
                &[update("refs/heads/topic", base, child)],
                "advance",
            ));
            let refused =
                apply(&node, &[create("refs/heads/topic", base)], "stale-create").unwrap();
            assert!(matches!(
                refused.commands[0].terminal.outcome,
                DecisionOutcome::Refused { .. }
            ));
            let deleted = accepted(apply(&node, &[delete("refs/heads/topic", child)], "delete"));
            let basis = snapshot(&node);
            let all = read(&node, &name, RefHistoryQuery::default()).unwrap();
            assert_eq!(
                changes(&all),
                vec![
                    (Some(child), None),
                    (Some(base), Some(child)),
                    (None, Some(base)),
                ]
            );
            assert!(all.history_complete);
            assert!(all.next_before_decision.is_none());
            assert_eq!(all.source_head, basis.basis().id());
            assert_eq!(
                all.repository_incarnation_id,
                node.repository_incarnation_id()
            );
            assert_eq!(all.object_format, format);
            for (entry, outcome) in all.entries.iter().zip([deleted, advanced, created]) {
                let command = &outcome.commands[0];
                assert_eq!(entry.tx_id, command.tx_id);
                assert_eq!(entry.decision_sequence, command.terminal.decision_sequence);
                let DecisionOutcome::Committed {
                    repository_commit_id,
                } = command.terminal.outcome
                else {
                    panic!("fixture must commit");
                };
                assert_eq!(entry.repository_commit_id, repository_commit_id);
            }
            assert_eq!(read(&node, &name, RefHistoryQuery::default()).unwrap(), all);
            assert_eq!(
                snapshot(&node).basis(),
                basis.basis(),
                "read never publishes a head"
            );

            let mut collected = Vec::new();
            let mut query = RefHistoryQuery {
                limit: 1,
                expected_head: Some(all.source_head),
                ..Default::default()
            };
            loop {
                let page = read(&node, &name, query).unwrap();
                collected.extend(page.entries);
                if page.history_complete {
                    assert!(page.next_before_decision.is_none());
                    break;
                }
                assert!(
                    page.next_before_decision < query.before_decision
                        || query.before_decision.is_none()
                );
                query.before_decision = page.next_before_decision;
            }
            assert_eq!(
                collected, all.entries,
                "no duplicate or missing cursor positions"
            );
            // The imported source is one native decision, not invented legacy history.
            let main = read(
                &node,
                &reference("refs/heads/main"),
                RefHistoryQuery::default(),
            )
            .unwrap();
            assert_eq!(changes(&main), vec![(None, Some(child))]);

            node.shutdown().unwrap();
            let mut node = OneNode::open_existing(scratch.config(format)).unwrap();
            node.bring_into_service_at_current_head().unwrap();
            assert_eq!(read(&node, &name, RefHistoryQuery::default()).unwrap(), all);
            accepted(apply(
                &node,
                &[create("refs/heads/unrelated", base)],
                "move-head",
            ));
            assert!(matches!(
                read(
                    &node,
                    &name,
                    RefHistoryQuery {
                        expected_head: Some(all.source_head),
                        before_decision: Some(all.entries[0].decision_sequence),
                        ..Default::default()
                    }
                ),
                Err(RefHistoryRefusal::SnapshotChanged)
            ));
            node.shutdown().unwrap();
        }
    }
}

#[test]
fn three_changes_in_one_native_microbatch_survive_an_unchanged_batch_net_root() {
    use fgit_admission::validate_receive_at_basis;
    use fgit_git_object::ParseLimits;
    use fgit_pack::{NativeChecksumVerifier, PackLimits, read_verified_pack};
    use fgit_wire::receive::{QuarantineReceipt, ReceiveCommand, ReceiveRequest};

    for format in [GitHashAlgorithm::Sha1, GitHashAlgorithm::Sha256] {
        let scratch = Scratch::new();
        let (node, base, child, _) = fixture_with_layout(
            &scratch,
            format,
            RootLayoutVersion::AuthorityBoundObjectClosureMerkleV2,
        );
        let selected = snapshot(&node);
        let name = RefName::try_new(b"refs/tags/history-\xff").unwrap();
        let zero = GitOid::from_hex(format, &"00".repeat(format.digest_len())).unwrap();
        let request = ReceiveRequest {
            commands: [(zero, base), (base, child), (child, zero)]
                .into_iter()
                .map(|(old, new)| ReceiveCommand {
                    old,
                    new,
                    ref_name: name.as_bytes().to_vec(),
                })
                .collect(),
            capabilities: Vec::new(),
            push_options: Vec::new(),
            certificate: None,
        };
        // Exercise the real native admission microbatch and original-object
        // validator. Wire intake separately forbids repeated command names;
        // this is evidence for the canonical history reader, not a Git client
        // compatibility claim.
        let mut bytes = b"PACK\0\0\0\x02\0\0\0\0".to_vec();
        match format {
            GitHashAlgorithm::Sha1 => bytes.extend_from_slice(&fgit_crypto::sha1_digest(&bytes)),
            GitHashAlgorithm::Sha256 => {
                bytes.extend_from_slice(&fgit_crypto::sha256_digest(&bytes))
            }
        }
        let limits = PackLimits::default();
        let pack = read_verified_pack(
            &bytes,
            format,
            &limits,
            &mut || true,
            &NativeChecksumVerifier,
        )
        .unwrap();
        let validator = node
            .production_quarantine_validator(
                &selected,
                limits,
                ParseLimits {
                    tree_reference_bytes: format.digest_len(),
                    ..ParseLimits::default()
                },
            )
            .unwrap();
        let validated = validate_receive_at_basis(
            &request,
            Some(&pack),
            &QuarantineReceipt {
                object_format: format,
                object_count: 0,
                pack_bytes: bytes.len(),
                delete_only: false,
            },
            selected.basis(),
            &validator,
            &mut || true,
        )
        .unwrap();
        let cx = node.request_context();
        let context = AdmissionContext {
            head_key: selected.authenticated().receipt().key().clone(),
            tenant_id: node.tenant_id(),
            repository_id: node.repository_id(),
            principal_id: principal(),
            idempotency_key: IdempotencyKey::new(b"native-history-microbatch".to_vec()).unwrap(),
            object_format: format,
        };
        let result = node
            .runtime()
            .block_on(node.admit_basis_bound_validated_receive_durable_in(
                &cx,
                &context,
                &validated,
                AdmissionLimits::default(),
            ))
            .unwrap();
        assert_eq!(result.commands.len(), 3);
        assert!(
            result.commands.iter().all(|command| matches!(
                command.terminal.outcome,
                DecisionOutcome::Committed { .. }
            )),
            "{result:?}"
        );
        let after = snapshot(&node);
        assert_eq!(
            after.basis().generation().get(),
            selected.basis().generation().get() + 1
        );
        assert_eq!(
            after.basis().body().ref_root,
            selected.basis().body().ref_root
        );
        let page = read(&node, &name, RefHistoryQuery::default()).unwrap();
        assert_eq!(
            changes(&page),
            vec![
                (Some(child), None),
                (Some(base), Some(child)),
                (None, Some(base)),
            ]
        );
        for (entry, command) in page.entries.iter().zip(result.commands.iter().rev()) {
            assert_eq!(entry.tx_id, command.tx_id);
            assert_eq!(entry.decision_sequence, command.terminal.decision_sequence);
        }
        let first = read(
            &node,
            &name,
            RefHistoryQuery {
                limit: 2,
                ..Default::default()
            },
        )
        .unwrap();
        assert_eq!(first.entries, page.entries[..2]);
        let second = read(
            &node,
            &name,
            RefHistoryQuery {
                limit: 2,
                before_decision: first.next_before_decision,
                expected_head: Some(first.source_head),
                ..Default::default()
            },
        )
        .unwrap();
        assert_eq!(second.entries, page.entries[2..]);
        assert!(second.history_complete);
        node.shutdown().unwrap();
    }
}

#[test]
fn cancellation_invalid_queries_and_independent_work_limits_never_return_partial_pages() {
    let scratch = Scratch::new();
    let (node, base, child, _) = fixture_with_layout(
        &scratch,
        GitHashAlgorithm::Sha1,
        RootLayoutVersion::LegacyWholeBody,
    );
    let name = reference("refs/heads/topic");
    accepted(apply(
        &node,
        &[create("refs/heads/topic", base)],
        "limit-create",
    ));
    accepted(apply(
        &node,
        &[update("refs/heads/topic", base, child)],
        "limit-advance",
    ));
    // A refused decision still consumes the scan budget.
    let refused = apply(&node, &[create("refs/heads/topic", base)], "limit-refused").unwrap();
    assert!(matches!(
        refused.commands[0].terminal.outcome,
        DecisionOutcome::Refused { .. }
    ));
    let request = node.request_context();
    request.cancel();
    assert!(matches!(
        node.runtime().block_on(node.ref_history_in(
            &request,
            &Default::default(),
            &name,
            RefHistoryQuery::default(),
        )),
        Err(RefHistoryRefusal::Cancelled)
    ));
    for query in [
        RefHistoryQuery {
            limit: 0,
            ..Default::default()
        },
        RefHistoryQuery {
            limit: 101,
            ..Default::default()
        },
        RefHistoryQuery {
            before_decision: Some(DecisionSequence::FIRST),
            ..Default::default()
        },
        RefHistoryQuery {
            limits: RefHistoryLimits {
                history_edges: MAX_HISTORY_EDGES + 1,
                ..Default::default()
            },
            ..Default::default()
        },
    ] {
        assert!(matches!(
            read(&node, &name, query),
            Err(RefHistoryRefusal::InvalidQuery(_))
        ));
    }
    for (limits, expected) in [
        (
            RefHistoryLimits {
                history_edges: 1,
                ..Default::default()
            },
            RefHistoryBound::HistoryEdges,
        ),
        (
            RefHistoryLimits {
                decisions: 1,
                ..Default::default()
            },
            RefHistoryBound::Decisions,
        ),
        (
            RefHistoryLimits {
                ref_state_bytes: 1,
                ..Default::default()
            },
            RefHistoryBound::RefStateBytes,
        ),
    ] {
        assert!(matches!(
            read(&node, &name, RefHistoryQuery { limits, ..Default::default() }),
            Err(RefHistoryRefusal::BoundExceeded(bound)) if bound == expected
        ));
    }
    node.shutdown().unwrap();
}

#[test]
fn current_hidden_policy_conceals_deleted_history_and_caller_rules_cannot_unhide_it() {
    use fgit_authority::AuthorityLimits;
    use fgit_authority_fsqlite::FsqliteAuthorityStore;
    use fgit_runtime::{BudgetClass, RuntimeProfile};
    use fgit_wire::visibility::RefVisibility;
    use fsqlite_types::cx::Cx as FsqliteCx;
    use std::time::Duration;
    let scratch = Scratch::new();
    let (node, base, _, _) = fixture_with_layout(
        &scratch,
        GitHashAlgorithm::Sha256,
        RootLayoutVersion::LegacyWholeBody,
    );
    let name = reference("refs/heads/private");
    accepted(apply(
        &node,
        &[create("refs/heads/private", base)],
        "private-create",
    ));
    accepted(apply(
        &node,
        &[delete("refs/heads/private", base)],
        "private-delete",
    ));
    let visible = read(&node, &name, RefHistoryQuery::default()).unwrap();
    assert_eq!(visible.entries.len(), 2);
    let mut caller_hidden = RefVisibility::default();
    caller_hidden
        .push_rule(name.as_bytes(), &Default::default())
        .unwrap();
    let denied = node
        .runtime()
        .block_on(node.ref_history_in(
            &node.request_context(),
            &caller_hidden,
            &name,
            RefHistoryQuery::default(),
        ))
        .unwrap();
    assert!(denied.entries.is_empty());
    assert!(denied.history_complete);

    let current = snapshot(&node);
    let head_key = current.authenticated().receipt().key().clone();
    let instance = current.authenticated().verified_against();
    let authority_path = node.storage_root().join("authority.fsqlite");
    let tenant = node.tenant_id();
    node.shutdown().unwrap();

    // Reopen the real embedded authority through its public native API. This
    // installs canonical policy through the existing authenticated policy CAS,
    // without seeding a projection's in-memory hidden-ref map.
    let policy = fgit_codec::HiddenRefPolicyBody {
        rules: vec![name.as_bytes().to_vec()],
    };
    let tx_id = fgit_types::TxId::from_digest(
        fgit_types::DigestAlgorithmId::try_new(2).unwrap(),
        fgit_types::CANONICAL_CODEC_VERSION,
        fgit_types::DigestBytes::try_new(&[0x71; 32]).unwrap(),
    );
    let runtime = RuntimeProfile::production(1).build().unwrap();
    {
        let cx = FsqliteCx::new();
        cx.set_native_cx(runtime.request_cx(BudgetClass::Database));
        let mut store = runtime
            .block_on(FsqliteAuthorityStore::open(
                &cx,
                authority_path
                    .into_os_string()
                    .into_string()
                    .expect("UTF-8 authority path"),
                instance,
                AuthorityLimits::default(),
            ))
            .unwrap();
        runtime
            .block_on(
                fgit_admission::merge::native::protection::publish_hidden_ref_policy_async(
                    &store,
                    &cx,
                    &head_key,
                    tenant,
                    Some(&policy),
                    tx_id,
                ),
            )
            .unwrap();
        runtime.block_on(store.close(&cx)).unwrap();
    }
    assert!(runtime.join_root(Duration::from_secs(5)));
    let mut node = OneNode::open_existing(scratch.config(GitHashAlgorithm::Sha256)).unwrap();
    node.bring_into_service_at_current_head().unwrap();

    let mut caller_unhide = RefVisibility::default();
    caller_unhide
        .push_rule(b"!refs/heads/private", &Default::default())
        .unwrap();
    let concealed = node
        .runtime()
        .block_on(node.ref_history_in(
            &node.request_context(),
            &caller_unhide,
            &name,
            RefHistoryQuery::default(),
        ))
        .unwrap();
    let absent = read(
        &node,
        &reference("refs/heads/never-created"),
        RefHistoryQuery::default(),
    )
    .unwrap();
    assert_eq!(concealed.entries, absent.entries);
    assert_eq!(concealed.next_before_decision, absent.next_before_decision);
    assert_eq!(concealed.history_complete, absent.history_complete);
    assert_eq!(concealed.source_head, absent.source_head);
    assert!(matches!(
        read(
            &node,
            &name,
            RefHistoryQuery {
                before_decision: Some(visible.entries[0].decision_sequence),
                expected_head: Some(visible.source_head),
                ..Default::default()
            }
        ),
        Err(RefHistoryRefusal::SnapshotChanged)
    ));
    node.shutdown().unwrap();
    let mut reopened = OneNode::open_existing(scratch.config(GitHashAlgorithm::Sha256)).unwrap();
    reopened.bring_into_service_at_current_head().unwrap();
    assert_eq!(
        read(&reopened, &name, RefHistoryQuery::default()).unwrap(),
        concealed
    );
    reopened.shutdown().unwrap();
}
