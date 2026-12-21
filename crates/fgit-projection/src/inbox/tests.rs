//! Real-driver tests of the notification read-model boundary. These are
//! mechanism tests; node/HTTP suites own end-to-end authentication evidence.

use std::future::Future;
use std::time::Duration;

use fgit_types::{CANONICAL_CODEC_VERSION, DigestAlgorithmId, DigestBytes, InternalObjectId};

use super::*;

fn digest(byte: u8) -> Digest {
    Digest::new(
        DigestAlgorithmId::try_new(2).expect("registered digest code point"),
        DigestBytes::try_new(&[byte; 32]).expect("digest width"),
    )
}

fn head(byte: u8) -> RepositoryAuthorityHeadId {
    let digest = digest(byte);
    RepositoryAuthorityHeadId::from_internal_object_id(InternalObjectId::new(
        digest.algorithm(),
        RepositoryAuthorityHeadId::DOMAIN_TAG,
        CANONICAL_CODEC_VERSION,
        *digest.bytes(),
    ))
    .expect("head identity")
}

fn binding() -> InboxSnapshotBinding {
    InboxSnapshotBinding {
        kind: InboxKind::Issue,
        tenant: TenantId::from_bytes([1; 16]),
        repository: RepositoryId::from_bytes([2; 16]),
        incarnation: RepositoryIncarnationId::from_bytes([3; 16]),
        authority_head: head(4),
        authority_head_generation: 7,
        forge_position_root: digest(5),
        outbox_root: digest(6),
        principal: PrincipalId::from_bytes([7; 16]),
    }
}

fn row(issue: u64) -> InboxRow {
    InboxRow {
        thread_number: issue,
        thread_version: 8,
        preference_version: None,
        read_through: None,
        latest_other_version: Some(7),
        reasons: vec![InboxReason::Author],
        muted: false,
    }
}

fn snapshot() -> InboxSnapshot {
    let mut authored = row(1);
    authored.reasons = vec![InboxReason::Participant, InboxReason::Author];
    let mut read = row(2);
    read.preference_version = Some(3);
    read.read_through = Some(7);
    read.reasons = vec![InboxReason::Assignee];
    let mut muted = row(3);
    muted.preference_version = Some(1);
    muted.reasons.clear();
    muted.muted = true;
    let mut subscribed = row(4);
    subscribed.preference_version = Some(2);
    subscribed.latest_other_version = None;
    subscribed.reasons = vec![InboxReason::Subscribed];
    InboxSnapshot {
        binding: binding(),
        rows: vec![subscribed, muted, read, authored],
    }
}

fn query(limit: u16) -> InboxQuery {
    InboxQuery {
        after_thread: None,
        limit: NonZeroU16::new(limit).expect("positive page"),
        unread_only: false,
        include_muted: false,
    }
}

fn run_case<F: Future<Output = Result<(), InboxError>>>(case: impl FnOnce(Cx) -> F) {
    let node = fgit_runtime::boot::RuntimeProfile::deterministic()
        .build()
        .expect("node");
    let runtime = asupersync::runtime::RuntimeBuilder::current_thread()
        .build()
        .expect("runtime");
    let cx = node.request_cx(fgit_runtime::meter::BudgetClass::Request);
    runtime
        .block_on(case(cx))
        .expect("real SQLite inbox mechanism");
    assert!(
        runtime.shutdown_timeout(Duration::from_secs(5)),
        "runtime drains"
    );
}

fn thread_numbers(page: &InboxPage) -> Vec<u64> {
    page.rows.iter().map(|row| row.thread_number).collect()
}

#[test]
fn typed_snapshot_pages_reasons_read_state_and_mute_are_coherent() {
    run_case(|cx| async move {
        let mut session = InboxSession::open_memory()?;
        session.install_snapshot(&cx, snapshot()).await?;
        let first = session.read_page(&cx, &binding(), query(2)).await?;
        assert_eq!(thread_numbers(&first), [1, 2]);
        assert_eq!(first.next_thread, Some(2));
        assert_eq!(
            first.rows[0].reasons,
            [InboxReason::Author, InboxReason::Participant]
        );
        assert!(first.rows[0].unread());
        assert!(!first.rows[1].unread());
        assert_eq!(first.rows[1].preference_version, Some(3));
        assert_eq!(first.rows[1].thread_version, 8);

        let second = session
            .read_page(
                &cx,
                &binding(),
                InboxQuery {
                    after_thread: first.next_thread,
                    ..query(2)
                },
            )
            .await?;
        assert_eq!(thread_numbers(&second), [4]);
        assert_eq!(second.next_thread, None);
        assert!(!second.rows[0].unread(), "only own activity is not unread");

        let unread = session
            .read_page(
                &cx,
                &binding(),
                InboxQuery {
                    unread_only: true,
                    ..query(100)
                },
            )
            .await?;
        assert_eq!(thread_numbers(&unread), [1]);
        let with_muted = session
            .read_page(
                &cx,
                &binding(),
                InboxQuery {
                    unread_only: true,
                    include_muted: true,
                    ..query(100)
                },
            )
            .await?;
        assert_eq!(thread_numbers(&with_muted), [1, 3]);
        assert!(with_muted.rows[1].muted);
        assert!(with_muted.rows[1].reasons.is_empty());
        session.close(&cx).await
    });
}

#[test]
fn every_source_coordinate_and_the_recipient_must_match() {
    run_case(|cx| async move {
        let mut session = InboxSession::open_memory()?;
        session.install_snapshot(&cx, snapshot()).await?;
        let original = binding();
        let twins = [
            InboxSnapshotBinding {
                tenant: TenantId::from_bytes([21; 16]),
                ..original
            },
            InboxSnapshotBinding {
                repository: RepositoryId::from_bytes([22; 16]),
                ..original
            },
            InboxSnapshotBinding {
                incarnation: RepositoryIncarnationId::from_bytes([23; 16]),
                ..original
            },
            InboxSnapshotBinding {
                authority_head: head(24),
                ..original
            },
            InboxSnapshotBinding {
                authority_head_generation: 8,
                ..original
            },
            InboxSnapshotBinding {
                forge_position_root: digest(25),
                ..original
            },
            InboxSnapshotBinding {
                outbox_root: digest(26),
                ..original
            },
            InboxSnapshotBinding {
                principal: PrincipalId::from_bytes([27; 16]),
                ..original
            },
        ];
        for twin in twins {
            assert!(matches!(
                session.read_page(&cx, &twin, query(100)).await,
                Err(InboxError::Refusal(InboxRefusal::SourceMismatch))
            ));
            assert_eq!(
                thread_numbers(&session.read_page(&cx, &original, query(100)).await?),
                [1, 2, 4]
            );
        }
        session.close(&cx).await
    });
}

#[test]
fn identical_replay_and_fresh_rebuild_produce_the_same_complete_page() {
    run_case(|cx| async move {
        let mut first = InboxSession::open_memory()?;
        first.install_snapshot(&cx, snapshot()).await?;
        let all = InboxQuery {
            include_muted: true,
            ..query(100)
        };
        let expected = first.read_page(&cx, &binding(), all).await?;
        let mut reordered = snapshot();
        reordered.rows.reverse();
        first.install_snapshot(&cx, reordered.clone()).await?;
        assert_eq!(first.read_page(&cx, &binding(), all).await?, expected);
        first.close(&cx).await?;

        // The whole disposable database is gone. Only the verified source
        // input survives; rebuilding it restores precisely the same page.
        let mut rebuilt = InboxSession::open_memory()?;
        rebuilt.install_snapshot(&cx, reordered).await?;
        assert_eq!(rebuilt.read_page(&cx, &binding(), all).await?, expected);
        rebuilt.close(&cx).await
    });
}

#[test]
fn refused_input_or_conflicting_replay_preserves_the_installed_generation() {
    run_case(|cx| async move {
        let mut session = InboxSession::open_memory()?;
        session.install_snapshot(&cx, snapshot()).await?;
        let expected = session.read_page(&cx, &binding(), query(100)).await?;

        let mut duplicate = snapshot();
        duplicate.rows.push(row(1));
        assert!(matches!(
            session.install_snapshot(&cx, duplicate).await,
            Err(InboxError::Refusal(InboxRefusal::DuplicateThread(1)))
        ));

        let mut changed = snapshot();
        changed.rows[3].latest_other_version = Some(6);
        assert!(matches!(
            session.install_snapshot(&cx, changed).await,
            Err(InboxError::Refusal(InboxRefusal::SnapshotConflict))
        ));

        let mut unrelated = row(99);
        unrelated.reasons.clear();
        assert!(matches!(
            session
                .install_snapshot(
                    &cx,
                    InboxSnapshot {
                        binding: binding(),
                        rows: vec![unrelated]
                    }
                )
                .await,
            Err(InboxError::Refusal(InboxRefusal::InvalidField(
                "unrelated_thread"
            )))
        ));
        assert_eq!(
            session.read_page(&cx, &binding(), query(100)).await?,
            expected
        );
        session.close(&cx).await
    });
}

#[test]
fn missing_rows_or_a_stored_foreign_recipient_never_pass_the_complete_gate() {
    run_case(|cx| async move {
        let mut session = InboxSession::open_memory()?;
        session.install_snapshot(&cx, snapshot()).await?;
        // Simulate local derived-state loss. The complete marker is retained.
        flatten(
            session
                .connection
                .execute(&cx, &store::delete::<StoredThread>(), &[])
                .await,
            "test_inbox_row_loss",
        )?;
        assert!(matches!(
            session.read_page(&cx, &binding(), query(100)).await,
            Err(InboxError::Refusal(InboxRefusal::IncompleteSnapshot))
        ));
        session.close(&cx).await?;

        let mut session = InboxSession::open_memory()?;
        session.install_snapshot(&cx, snapshot()).await?;
        let mut foreign = snapshot();
        foreign.binding.principal = PrincipalId::from_bytes([99; 16]);
        let foreign = StoredInbox::from_snapshot(&foreign)?;
        let (statement, params) = store::insert(&foreign);
        flatten(
            session
                .connection
                .execute(&cx, &store::delete::<StoredInbox>(), &[])
                .await,
            "test_remove_inbox_marker",
        )?;
        flatten(
            session.connection.execute(&cx, &statement, &params).await,
            "test_foreign_inbox_marker",
        )?;
        assert!(matches!(
            session.read_page(&cx, &binding(), query(100)).await,
            Err(InboxError::Refusal(InboxRefusal::SourceMismatch))
        ));
        session.close(&cx).await
    });
}

#[test]
fn empty_snapshot_has_a_real_marker_and_limits_refuse_before_disclosure() {
    run_case(|cx| async move {
        let mut session = InboxSession::open_memory()?;
        assert!(matches!(
            session.read_page(&cx, &binding(), query(100)).await,
            Err(InboxError::Refusal(InboxRefusal::SnapshotMissing))
        ));
        session
            .install_snapshot(
                &cx,
                InboxSnapshot {
                    binding: binding(),
                    rows: Vec::new(),
                },
            )
            .await?;
        let page = session.read_page(&cx, &binding(), query(100)).await?;
        assert!(page.rows.is_empty());
        assert_eq!(page.binding, binding());
        assert_eq!(page.next_thread, None);
        assert!(matches!(
            session.read_page(&cx, &binding(), query(101)).await,
            Err(InboxError::Refusal(InboxRefusal::PageLimit { .. }))
        ));
        assert!(matches!(
            session
                .read_page(
                    &cx,
                    &binding(),
                    InboxQuery {
                        after_thread: Some(u64::MAX),
                        ..query(1)
                    }
                )
                .await,
            Err(InboxError::Storage(ProjectionError::OutOfRange {
                field: "after_thread",
                ..
            }))
        ));
        session.close(&cx).await
    });
}

#[test]
fn cancelled_request_returns_no_page_and_explicitly_closes_its_worker() {
    run_case(|cx| async move {
        let mut session = InboxSession::open_memory()?;
        session.install_snapshot(&cx, snapshot()).await?;
        cx.set_cancel_requested(true);
        assert!(matches!(
            session.sync_snapshot(&cx, snapshot()).await,
            Err(InboxError::Storage(ProjectionError::Cancelled {
                step: "inbox_sync",
                ..
            }))
        ));
        assert!(matches!(
            session.read_page(&cx, &binding(), query(100)).await,
            Err(InboxError::Storage(ProjectionError::Cancelled {
                step: "inbox_begin_read",
                ..
            }))
        ));
        // Closing is still awaited under the cancelled request context. The
        // driver closes its worker rather than starting another query.
        session.close(&cx).await
    });
}

#[test]
fn future_or_fabricated_preference_cursors_and_reason_sets_are_refused() {
    let mut offered = row(1);
    offered.latest_other_version = Some(9);
    assert!(matches!(
        offered.normalize(),
        Err(InboxError::Refusal(InboxRefusal::InvalidField(
            "latest_other_version"
        )))
    ));
    let mut offered = row(1);
    offered.read_through = Some(7);
    assert!(matches!(
        offered.normalize(),
        Err(InboxError::Refusal(InboxRefusal::InvalidField(
            "preference_version"
        )))
    ));
    let mut offered = row(1);
    offered.reasons.push(InboxReason::Author);
    assert!(matches!(
        offered.normalize(),
        Err(InboxError::Refusal(InboxRefusal::InvalidField(
            "duplicate_reason"
        )))
    ));
    let mut offered = row(1);
    offered.preference_version = Some(1);
    offered.muted = true;
    offered.reasons = vec![InboxReason::Subscribed];
    assert!(matches!(
        offered.normalize(),
        Err(InboxError::Refusal(InboxRefusal::InvalidField(
            "muted_subscription"
        )))
    ));
    let mut offered = row(1);
    offered.preference_version = Some(1);
    offered.read_through = Some(7);
    assert!(!offered.unread());
    offered.read_through = None;
    assert!(
        offered.unread(),
        "clearing the canonical cursor restores unread state"
    );
}

#[test]
fn identical_numbers_and_source_roots_cannot_cross_inbox_kinds() {
    run_case(|cx| async move {
        let mut session = InboxSession::open_memory()?;
        session.install_snapshot(&cx, snapshot()).await?;
        let mut discussion = binding();
        discussion.kind = InboxKind::Discussion;
        assert!(matches!(
            session.read_page(&cx, &discussion, query(10)).await,
            Err(InboxError::Refusal(InboxRefusal::SourceMismatch))
        ));
        let mut other = snapshot();
        other.binding = discussion;
        assert!(matches!(
            session.install_snapshot(&cx, other).await,
            Err(InboxError::Refusal(InboxRefusal::SourceMismatch))
        ));
        session.close(&cx).await?;
        let mut session = InboxSession::open_memory()?;
        let mut discussion_rows = snapshot();
        discussion_rows.binding = discussion;
        session.install_snapshot(&cx, discussion_rows).await?;
        let page = session.read_page(&cx, &discussion, query(10)).await?;
        assert_eq!(page.binding.kind, InboxKind::Discussion);
        assert_eq!(page.rows[0].thread_number, 1);
        assert!(page.rows[0].unread());
        session.close(&cx).await
    });
}

#[test]
fn pull_request_activity_prefix_is_kind_bound_and_rebuilds_with_the_same_unread_state() {
    run_case(|cx| async move {
        let mut pull_binding = binding();
        pull_binding.kind = InboxKind::PullRequest;
        let mut pull_rows = snapshot();
        pull_rows.binding = pull_binding;
        // Independent native lifecycle/comment/reviewer versions have already
        // been folded by the canonical reader into this observed activity prefix.
        pull_rows.rows[0].thread_version = 14;
        pull_rows.rows[0].latest_other_version = Some(13);
        pull_rows.rows[0].read_through = Some(12);
        let mut first = InboxSession::open_memory()?;
        first.install_snapshot(&cx, pull_rows.clone()).await?;
        let page = first.read_page(&cx, &pull_binding, query(100)).await?;
        for kind in [InboxKind::Issue, InboxKind::Discussion] {
            let other = InboxSnapshotBinding {
                kind,
                ..pull_binding
            };
            assert!(matches!(
                first.read_page(&cx, &other, query(100)).await,
                Err(InboxError::Refusal(InboxRefusal::SourceMismatch))
            ));
        }
        first.close(&cx).await?;
        let mut rebuilt = InboxSession::open_memory()?;
        rebuilt.install_snapshot(&cx, pull_rows).await?;
        assert_eq!(
            rebuilt.read_page(&cx, &pull_binding, query(100)).await?,
            page
        );
        assert_eq!(page.binding.kind.name(), "pull_request");
        let activity = page.rows.iter().find(|row| row.thread_number == 4).unwrap();
        assert_eq!(activity.thread_version, 14);
        assert_eq!(activity.read_through, Some(12));
        assert!(activity.unread());
        rebuilt.close(&cx).await
    });
}

fn scratch_db_path(label: &str) -> (std::path::PathBuf, std::path::PathBuf) {
    static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);
    let stamp = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .expect("clock")
        .as_nanos();
    let dir = std::env::temp_dir().join(format!(
        "fgit-inbox-projection-{label}-{}-{stamp}-{}",
        std::process::id(),
        NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
    ));
    std::fs::create_dir_all(&dir).expect("create inbox projection scratch dir");
    let db = dir.join("inbox.sqlite");
    (dir, db)
}

#[test]
fn file_backed_sync_reuses_matching_watermark_and_invalidates_on_basis_or_visibility_change() {
    let (dir, db) = scratch_db_path("watermark");
    run_case(|cx| {
        let db = db.clone();
        async move {
            let mut first = InboxSession::open_file(&db)?;
            assert_eq!(
                first.sync_snapshot(&cx, snapshot()).await?,
                InboxSyncOutcome::InstalledGeneration
            );
            let page_one = first.read_page(&cx, &binding(), query(2)).await?;
            assert_eq!(thread_numbers(&page_one), [1, 2]);
            first.close(&cx).await?;

            // Reopening at the unchanged watermark reuses stored rows without rewriting.
            let mut second = InboxSession::open_file(&db)?;
            let mut reordered = snapshot();
            reordered.rows.reverse();
            assert_eq!(
                second.sync_snapshot(&cx, reordered).await?,
                InboxSyncOutcome::ReusedWatermark
            );
            let page_two = second
                .read_page(
                    &cx,
                    &binding(),
                    InboxQuery {
                        after_thread: page_one.next_thread,
                        ..query(2)
                    },
                )
                .await?;
            assert_eq!(thread_numbers(&page_two), [4]);
            second.close(&cx).await?;

            // Advancing authority_head, forge_position_root, outbox_root, or
            // hidden-ref-filtered row content installs the new generation.
            for updated in [
                {
                    let mut next = snapshot();
                    next.binding.authority_head = head(41);
                    next.binding.authority_head_generation = 8;
                    next
                },
                {
                    let mut next = snapshot();
                    next.binding.forge_position_root = digest(42);
                    next
                },
                {
                    let mut next = snapshot();
                    next.binding.outbox_root = digest(43);
                    next
                },
                {
                    // Retained head with identical roots, but current hidden-ref
                    // policy filtered out thread #4 before building snapshot.rows.
                    let mut filtered = snapshot();
                    filtered.rows.retain(|entry| entry.thread_number != 4);
                    filtered
                },
            ] {
                let mut session = InboxSession::open_file(&db)?;
                let expected_binding = updated.binding;
                let expected_threads: Vec<u64> = {
                    let mut nums: Vec<u64> = updated
                        .rows
                        .iter()
                        .filter(|entry| !entry.muted)
                        .map(|entry| entry.thread_number)
                        .collect();
                    nums.sort_unstable();
                    nums
                };
                assert_eq!(
                    session.sync_snapshot(&cx, updated.clone()).await?,
                    InboxSyncOutcome::InstalledGeneration
                );
                assert_eq!(
                    thread_numbers(
                        &session
                            .read_page(&cx, &expected_binding, query(100))
                            .await?
                    ),
                    expected_threads
                );
                assert_eq!(
                    session.sync_snapshot(&cx, updated).await?,
                    InboxSyncOutcome::ReusedWatermark
                );
                session.close(&cx).await?;
            }
            Ok(())
        }
    });
    let _ = std::fs::remove_dir_all(dir);
}

#[test]
fn file_backed_sparse_sync_only_writes_the_changed_rows_and_complete_marker() {
    async fn changes(session: &InboxSession, cx: &Cx) -> Result<i64, InboxError> {
        let count = flatten(
            session
                .connection
                .query_one(cx, "SELECT total_changes() AS row_count", &[])
                .await,
            "inbox_test_changes",
        )?;
        model::read_count(count.as_ref())
    }

    let (dir, db) = scratch_db_path("sparse");
    run_case(|cx| async move {
        let mut initial = InboxSnapshot {
            binding: binding(),
            rows: (1..=64).map(row).collect(),
        };
        initial.binding.kind = InboxKind::PullRequest;
        let mut seed = InboxSession::open_file(&db)?;
        seed.sync_snapshot(&cx, initial.clone()).await?;
        seed.close(&cx).await?;

        let mut session = InboxSession::open_file(&db)?;
        let start = changes(&session, &cx).await?;
        let mut advanced = initial.clone();
        advanced.binding.authority_head = head(11);
        advanced.binding.authority_head_generation += 1;
        advanced.rows.reverse();
        assert_eq!(
            session.sync_snapshot(&cx, advanced.clone()).await?,
            InboxSyncOutcome::InstalledGeneration
        );
        let marker_only = changes(&session, &cx).await?;
        assert_eq!(marker_only - start, 2, "only replace the marker");
        assert!(matches!(
            session.read_page(&cx, &initial.binding, query(3)).await,
            Err(InboxError::Refusal(InboxRefusal::SourceMismatch))
        ));
        assert_eq!(
            session.sync_snapshot(&cx, advanced.clone()).await?,
            InboxSyncOutcome::ReusedWatermark
        );
        assert_eq!(changes(&session, &cx).await?, marker_only);

        // Exercise a visibility removal, a same-key change, a new high key
        // and a filtered lookahead across generations.
        advanced.binding.authority_head = head(12);
        advanced.binding.authority_head_generation += 1;
        advanced.rows.retain(|r| r.thread_number != 2);
        advanced.rows.push(row(65));
        let read = advanced
            .rows
            .iter_mut()
            .find(|r| r.thread_number == 3)
            .expect("seed thread");
        read.preference_version = Some(1);
        read.read_through = Some(7);
        assert_eq!(
            session.sync_snapshot(&cx, advanced.clone()).await?,
            InboxSyncOutcome::InstalledGeneration
        );
        let edited = changes(&session, &cx).await?;
        assert_eq!(edited - marker_only, 6, "two deletes, two inserts, marker");
        let mut cold = InboxSession::open_memory()?;
        cold.install_snapshot(&cx, advanced.clone()).await?;
        let unread = InboxQuery {
            unread_only: true,
            ..query(2)
        };
        let page = session.read_page(&cx, &advanced.binding, unread).await?;
        assert_eq!(thread_numbers(&page), [1, 4]);
        assert_eq!(page.next_thread, Some(4));
        for request in [
            query(100),
            unread,
            InboxQuery {
                after_thread: Some(63),
                ..unread
            },
        ] {
            assert_eq!(
                session.read_page(&cx, &advanced.binding, request).await?,
                cold.read_page(&cx, &advanced.binding, request).await?
            );
        }
        cold.close(&cx).await?;

        // Equal thread numbers and values across recipients must go through
        // full replacement, even if their visible lists happen to coincide.
        advanced.binding.principal = PrincipalId::from_bytes([99; 16]);
        session.sync_snapshot(&cx, advanced.clone()).await?;
        assert!(changes(&session, &cx).await? - edited >= 65);
        assert_eq!(
            session
                .read_page(&cx, &advanced.binding, query(100))
                .await?
                .rows
                .len(),
            64
        );
        session.close(&cx).await
    });
    let _ = std::fs::remove_dir_all(dir);
}

#[test]
fn failed_marker_write_rolls_back_sparse_changes_before_retry() {
    run_case(|cx| async move {
        let mut session = InboxSession::open_memory()?;
        // A real constraint rejects the final marker after the thread writes.
        let schema = store::create::<StoredInbox>();
        let constrained = format!(
            "{}, CHECK (authority_head_generation <> 8))",
            schema.strip_suffix(')').expect("end of table definition")
        );
        flatten(
            session.connection.execute(&cx, &constrained, &[]).await,
            "inbox_reject_generation_eight",
        )?;
        let mut offered = snapshot();
        session.sync_snapshot(&cx, offered.clone()).await?;
        let request = InboxQuery {
            include_muted: true,
            ..query(100)
        };
        let original = session.read_page(&cx, &binding(), request).await?;
        offered.rows.retain(|r| r.thread_number != 2);
        offered.rows.push(row(5));
        offered.binding.authority_head_generation = 8;
        offered.binding.authority_head = head(8);
        assert!(matches!(
            session.sync_snapshot(&cx, offered.clone()).await,
            Err(InboxError::Storage(ProjectionError::Sql(_)))
        ));
        assert_eq!(session.read_page(&cx, &binding(), request).await?, original);
        offered.binding.authority_head_generation = 9;
        offered.binding.authority_head = head(9);
        session.sync_snapshot(&cx, offered.clone()).await?;
        let changed = session.read_page(&cx, &offered.binding, request).await?;
        assert_eq!(thread_numbers(&changed), [1, 3, 4, 5]);
        session.close(&cx).await
    });
}

#[test]
fn file_backed_page_refuses_same_count_drift_between_sync_and_read() {
    let (dir, db) = scratch_db_path("page-drift");
    run_case(|cx| async move {
        let mut session = InboxSession::open_file(&db)?;
        session.sync_snapshot(&cx, snapshot()).await?;
        let unread = InboxQuery {
            unread_only: true,
            ..query(2)
        };
        let later = InboxQuery {
            after_thread: Some(1),
            ..query(1)
        };
        for (sql, request, numbers, cursor) in [
            // #4 replaces #2 in the lookahead without changing the visible
            // rows or the cursor. The next case loses the cursor entirely.
            (
                "UPDATE fgit_thread_inbox_thread SET muted = 1 WHERE thread_number = 2",
                query(1),
                vec![1],
                Some(1),
            ),
            (
                "UPDATE fgit_thread_inbox_thread SET reason_mask = 1, muted = 1 WHERE thread_number = 4",
                later,
                vec![2],
                Some(2),
            ),
            (
                "UPDATE fgit_thread_inbox_thread SET latest_other_version = NULL, unread = 0 WHERE thread_number = 1",
                unread,
                vec![1],
                None,
            ),
            (
                "UPDATE fgit_thread_inbox_thread SET read_through = NULL, unread = 1 WHERE thread_number = 2",
                unread,
                vec![1],
                None,
            ),
            (
                "UPDATE fgit_thread_inbox_thread SET thread_version = 9 WHERE thread_number = 2",
                later,
                vec![2],
                Some(2),
            ),
        ] {
            assert_eq!(
                session.sync_snapshot(&cx, snapshot()).await?,
                InboxSyncOutcome::ReusedWatermark
            );
            let original = session.read_page(&cx, &binding(), request).await?;
            assert_eq!(thread_numbers(&original), numbers);
            assert_eq!(original.next_thread, cursor);
            // Each modified row is individually well formed. Neither the
            // count nor the complete marker changes.
            flatten(
                session.connection.execute(&cx, sql, &[]).await,
                "change_inbox_after_sync",
            )?;
            assert!(
                matches!(
                    session.read_page(&cx, &binding(), request).await,
                    Err(InboxError::Refusal(InboxRefusal::CorruptRow))
                ),
                "{sql}"
            );
            assert_eq!(
                session.sync_snapshot(&cx, snapshot()).await?,
                InboxSyncOutcome::InstalledGeneration
            );
            assert_eq!(session.read_page(&cx, &binding(), request).await?, original);
        }
        session.close(&cx).await
    });
    let _ = std::fs::remove_dir_all(dir);
}

#[test]
fn page_requires_the_selected_digest_even_when_the_binding_stays_the_same() {
    run_case(|cx| async move {
        let mut session = InboxSession::open_memory()?;
        session.install_snapshot(&cx, snapshot()).await?;
        session.install_snapshot(&cx, snapshot()).await?;
        let original = session.read_page(&cx, &binding(), query(2)).await?;
        assert_eq!(original.next_thread, Some(2));
        let mut filtered = snapshot();
        filtered.rows.retain(|entry| entry.thread_number != 4);
        let marker = prepare_snapshot(filtered.clone())?.marker;
        flatten(
            session
                .connection
                .execute(
                    &cx,
                    "UPDATE fgit_thread_inbox_complete SET content_digest = ?1",
                    &[sqlmodel_core::Value::Text(marker.content_digest)],
                )
                .await,
            "change_inbox_digest_after_install",
        )?;
        assert!(matches!(
            session.read_page(&cx, &binding(), query(2)).await,
            Err(InboxError::Refusal(InboxRefusal::SnapshotConflict))
        ));
        // A legitimate visibility change at that head takes effect only
        // through a successful sync of the newly authorized source.
        assert_eq!(
            session.sync_snapshot(&cx, filtered).await?,
            InboxSyncOutcome::InstalledGeneration
        );
        let changed = session.read_page(&cx, &binding(), query(2)).await?;
        assert_eq!(changed.rows, original.rows);
        assert_eq!(changed.next_thread, None);
        let mut invalid = snapshot();
        invalid.rows.push(row(1));
        assert!(matches!(
            session.sync_snapshot(&cx, invalid).await,
            Err(InboxError::Refusal(InboxRefusal::DuplicateThread(1)))
        ));
        assert_eq!(session.read_page(&cx, &binding(), query(2)).await?, changed);
        session.close(&cx).await
    });
}

#[test]
fn file_backed_sync_repairs_row_tamper_and_upgrades_legacy_v2_schema() {
    let (dir, db) = scratch_db_path("tamper-and-upgrade");
    run_case(|cx| {
        let db = db.clone();
        async move {
            let mut session = InboxSession::open_file(&db)?;
            assert_eq!(
                session.sync_snapshot(&cx, snapshot()).await?,
                InboxSyncOutcome::InstalledGeneration
            );
            // Tamper: delete thread #1 directly in SQLite while leaving the v3 complete marker.
            flatten(
                session
                    .connection
                    .execute(
                        &cx,
                        "DELETE FROM \"fgit_thread_inbox_thread\" WHERE \"thread_number\" = 1",
                        &[],
                    )
                    .await,
                "tamper_delete_one_row",
            )?;
            session.close(&cx).await?;

            let mut repaired = InboxSession::open_file(&db)?;
            assert_eq!(
                repaired.sync_snapshot(&cx, snapshot()).await?,
                InboxSyncOutcome::InstalledGeneration
            );
            assert_eq!(
                thread_numbers(&repaired.read_page(&cx, &binding(), query(100)).await?),
                [1, 2, 4]
            );
            // Refused input does not clobber the repaired watermark.
            let mut duplicate = snapshot();
            duplicate.rows.push(row(1));
            assert!(matches!(
                repaired.sync_snapshot(&cx, duplicate).await,
                Err(InboxError::Refusal(InboxRefusal::DuplicateThread(1)))
            ));
            assert_eq!(
                repaired.sync_snapshot(&cx, snapshot()).await?,
                InboxSyncOutcome::ReusedWatermark
            );
            // Simulate an older v2 schema lacking the `content_digest` column.
            for sql in [
                "DROP TABLE IF EXISTS \"fgit_thread_inbox_thread\"",
                "DROP TABLE IF EXISTS \"fgit_thread_inbox_complete\"",
                "CREATE TABLE \"fgit_thread_inbox_complete\" (\"singleton\" BIGINT NOT NULL CHECK (singleton = 1), \"profile\" TEXT NOT NULL, \"schema_generation\" BIGINT NOT NULL, PRIMARY KEY (\"singleton\"))",
                "INSERT INTO \"fgit_thread_inbox_complete\" (\"singleton\", \"profile\", \"schema_generation\") VALUES (1, 'frankengit/thread-notification-inbox/v2', 2)",
            ] {
                flatten(
                    repaired.connection.execute(&cx, sql, &[]).await,
                    "install_legacy_v2_marker",
                )?;
            }
            repaired.close(&cx).await?;

            let mut upgraded = InboxSession::open_file(&db)?;
            assert_eq!(
                upgraded.sync_snapshot(&cx, snapshot()).await?,
                InboxSyncOutcome::InstalledGeneration
            );
            assert_eq!(
                thread_numbers(&upgraded.read_page(&cx, &binding(), query(100)).await?),
                [1, 2, 4]
            );
            assert_eq!(
                upgraded.sync_snapshot(&cx, snapshot()).await?,
                InboxSyncOutcome::ReusedWatermark
            );
            upgraded.close(&cx).await
        }
    });
    let _ = std::fs::remove_dir_all(dir);
}

#[test]
fn property_wipe_and_rebuild_matches_incremental_sync_across_randomized_inbox_states() {
    fn next_rand(state: &mut u64) -> u64 {
        *state = state
            .wrapping_mul(6_364_136_223_846_793_005)
            .wrapping_add(1_442_695_040_888_963_407);
        *state
    }

    let (dir, db_incremental) = scratch_db_path("prop-incremental");
    let db_rebuilt = dir.join("rebuilt.sqlite");
    run_case(|cx| {
        let db_incremental = db_incremental.clone();
        let db_rebuilt = db_rebuilt.clone();
        async move {
            let mut rng = 0x5EED_F645_1234_ABCD_u64;
            let kinds = [
                InboxKind::Issue,
                InboxKind::Discussion,
                InboxKind::PullRequest,
            ];
            let all_reasons = [
                InboxReason::Author,
                InboxReason::Participant,
                InboxReason::Assignee,
                InboxReason::Subscribed,
            ];

            for step in 1u64..=24 {
                let kind = kinds[(step as usize) % kinds.len()];
                let mut step_binding = binding();
                step_binding.kind = kind;
                step_binding.authority_head = head((step as u8).wrapping_add(10));
                step_binding.authority_head_generation = step;
                step_binding.forge_position_root = digest((step as u8).wrapping_add(50));
                step_binding.outbox_root = digest((step as u8).wrapping_add(90));

                let thread_count = (next_rand(&mut rng) % 12) + 1;
                let mut rows = Vec::with_capacity(thread_count as usize);
                for offset in 0..thread_count {
                    let thread_number = offset * 2 + 1 + (next_rand(&mut rng) % 2);
                    let thread_version = (next_rand(&mut rng) % 20) + 1;
                    let latest_other_version = if next_rand(&mut rng).is_multiple_of(4) {
                        None
                    } else {
                        Some((next_rand(&mut rng) % thread_version) + 1)
                    };
                    let pref_version = if next_rand(&mut rng).is_multiple_of(3) {
                        None
                    } else {
                        Some((next_rand(&mut rng) % 5) + 1)
                    };
                    let read_through =
                        if pref_version.is_some() && next_rand(&mut rng).is_multiple_of(2) {
                            Some((next_rand(&mut rng) % thread_version) + 1)
                        } else {
                            None
                        };
                    let muted = pref_version.is_some() && next_rand(&mut rng).is_multiple_of(4);
                    let mut reasons = Vec::new();
                    for reason in all_reasons {
                        if reason == InboxReason::Subscribed && (pref_version.is_none() || muted) {
                            continue;
                        }
                        if next_rand(&mut rng).is_multiple_of(3) {
                            reasons.push(reason);
                        }
                    }
                    if reasons.is_empty() && !muted {
                        reasons.push(InboxReason::Author);
                    }
                    rows.push(InboxRow {
                        thread_number,
                        thread_version,
                        preference_version: pref_version,
                        read_through,
                        latest_other_version,
                        reasons,
                        muted,
                    });
                }
                // Deliberately permute row input order across generations to test
                // canonical ordering & digest invariance.
                let mut permuted_rows = rows.clone();
                permuted_rows.reverse();

                let snap_inc = InboxSnapshot {
                    binding: step_binding,
                    rows,
                };
                let snap_reb = InboxSnapshot {
                    binding: step_binding,
                    rows: permuted_rows,
                };

                let mut incremental = InboxSession::open_file(&db_incremental)?;
                assert_eq!(
                    incremental.sync_snapshot(&cx, snap_inc).await?,
                    InboxSyncOutcome::InstalledGeneration
                );

                // Wipe database + all prefix-matched fsqlite sidecars and rebuild from scratch.
                if let (Some(parent), Some(stem)) = (db_rebuilt.parent(), db_rebuilt.file_name())
                    && let Ok(entries) = std::fs::read_dir(parent)
                {
                    let prefix = stem.as_encoded_bytes();
                    for entry in entries.flatten() {
                        if entry.file_name().as_encoded_bytes().starts_with(prefix) {
                            let _ = std::fs::remove_file(entry.path());
                        }
                    }
                }
                let mut rebuilt = InboxSession::open_file(&db_rebuilt)?;
                assert_eq!(
                    rebuilt.sync_snapshot(&cx, snap_reb).await?,
                    InboxSyncOutcome::InstalledGeneration
                );

                // Compare every filter combination and paged read byte-for-byte.
                for (unread_only, include_muted) in
                    [(false, false), (true, false), (false, true), (true, true)]
                {
                    let q = InboxQuery {
                        after_thread: None,
                        limit: NonZeroU16::new(3).expect("limit"),
                        unread_only,
                        include_muted,
                    };
                    let p_inc = incremental.read_page(&cx, &step_binding, q).await?;
                    let p_reb = rebuilt.read_page(&cx, &step_binding, q).await?;
                    assert_eq!(
                        p_inc, p_reb,
                        "step {step} unread={unread_only} muted={include_muted}"
                    );
                    if let Some(after) = p_inc.next_thread {
                        let q2 = InboxQuery {
                            after_thread: Some(after),
                            ..q
                        };
                        let p_inc2 = incremental.read_page(&cx, &step_binding, q2).await?;
                        let p_reb2 = rebuilt.read_page(&cx, &step_binding, q2).await?;
                        assert_eq!(p_inc2, p_reb2, "step {step} page 2");
                    }
                }
                incremental.close(&cx).await?;
                rebuilt.close(&cx).await?;
            }
            Ok(())
        }
    });
    let _ = std::fs::remove_dir_all(dir);
}
