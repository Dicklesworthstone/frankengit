//! Partial coverage is explicit: a verified suffix never stands in for genesis.
//! These tests count actual model-store reads, not native latency or throughput.
use super::*;
use fgit_authority::{StoreInstanceId, authority_head_identity};
use fgit_types::RepositoryId;

const INDEX_BYTES: usize = 32 * 1024 * 1024;

fn build(f: &Fixture, after: ForgeEventCursor) -> VerifiedEventIndex {
    ready(VerifiedEventIndex::build_from_cursor_at(
        &f.store,
        &(),
        &f.basis,
        after,
        INDEX_BYTES,
        &|| false,
    ))
    .unwrap()
}

fn page(
    f: &Fixture,
    index: &VerifiedEventIndex,
    after: Option<ForgeEventCursor>,
    limit: u16,
) -> Result<ForgeEventPage, AdmissionError> {
    ready(index.read_page_at(&f.store, &(), &f.basis, after, limit, &|| false))
}

fn refuses<T: std::fmt::Debug>(result: Result<T, AdmissionError>, code: RefusalCode) {
    assert!(
        matches!(&result, Err(AdmissionError::AsyncProjectionUnavailable(actual)) if *actual == code),
        "expected {code:?}, observed {result:?}",
    );
}

#[test]
fn resumed_suffix_build_and_later_pages_do_not_read_unrelated_prefixes() {
    for prefix in [4_u64, 64] {
        let mut f = Fixture::new();
        for _ in 0..prefix + 4 {
            f.append(&[1]);
        }
        let after = cursor(prefix + 1, 0);
        let expected = f.page(Some(after), 1).unwrap();
        f.store.reset();
        let index = build(&f, after);
        assert_eq!(index.coverage_start(), Some(prefix + 1));
        assert_eq!(f.store.count(), 8, "only four predecessor/batch pairs");
        f.store.reset();
        assert_eq!(page(&f, &index, Some(after), 1).unwrap(), expected);
        assert_eq!(f.store.count(), 3, "cursor, selected batch and lookahead");
        for sequence in prefix + 1..=prefix + 4 {
            let after = Some(cursor(sequence, 0));
            let expected = f.page(after, 1).unwrap();
            f.store.reset();
            assert_eq!(page(&f, &index, after, 1).unwrap(), expected);
            assert!(f.store.count() <= 3);
        }
        for corrupt in [false, true] {
            f.store.fault(Some(batch_key(&f.heads[0])), corrupt);
            f.store.reset();
            let rebuilt = build(&f, after);
            assert_eq!(f.store.count(), 8);
            assert_eq!(page(&f, &rebuilt, Some(after), 1).unwrap(), expected);
            assert!(
                f.page(None, 1).is_err(),
                "a full replay still requires the prefix"
            );
            f.store.fault(None, false);
        }
    }
}

#[test]
fn suffix_pages_match_replay_across_microbatches_empty_commits_and_checkpoints() {
    let mut f = Fixture::new();
    f.append(&[2, 0]);
    f.checkpoint();
    f.append(&[3, 0, 1, 2]);
    f.append_reference_empty(2);
    f.append(&[]);
    f.checkpoint();
    let index = build(&f, cursor(3, 1));
    let full = f.page(None, 100).unwrap();
    for event in full
        .events
        .iter()
        .filter(|row| row.cursor.repository_sequence >= 3)
    {
        for limit in 1..=8 {
            assert_eq!(
                page(&f, &index, Some(event.cursor), limit).unwrap(),
                f.page(Some(event.cursor), limit).unwrap(),
                "cursor={:?}, limit={limit}",
                event.cursor,
            );
        }
    }
    assert!(
        index.covers_cursor(Some(cursor(3, 0))),
        "the whole boundary record is covered"
    );
    for after in [None, Some(cursor(1, 0))] {
        f.store.reset();
        assert!(!index.covers_cursor(after));
        refuses(page(&f, &index, after, 1), RefusalCode::EvidenceStale);
        assert_eq!(
            f.store.count(),
            0,
            "uncovered history cannot yield a truncated page"
        );
    }
    for bad in [
        cursor(3, 3),
        cursor(3, u32::MAX),
        cursor(4, 0),
        cursor(9, 0),
    ] {
        refuses(page(&f, &index, Some(bad), 1), RefusalCode::EvidenceStale);
    }
    refuses(
        page(
            &f,
            &index,
            Some(ForgeEventCursor {
                repository_sequence: 0,
                event_index: 0,
            }),
            1,
        ),
        RefusalCode::EvidenceInvalid,
    );
    let first_record_suffix = build(&f, cursor(1, 0));
    assert_eq!(first_record_suffix.coverage_start(), Some(1));
    assert!(!first_record_suffix.covers_cursor(None));
    refuses(
        page(&f, &first_record_suffix, None, 1),
        RefusalCode::EvidenceStale,
    );
}

#[test]
fn suffix_preflight_and_retention_charge_only_covered_descriptors() {
    let mut f = Fixture::new();
    f.append(&[1; 32]);
    let after = cursor(31, 0);
    let index = build(&f, after);
    let bytes = index.retained_bytes();
    f.store.reset();
    assert!(VerifiedEventIndex::fits_cursor_retention_budget(
        &f.basis,
        Some(after),
        bytes
    ));
    assert!(!VerifiedEventIndex::fits_retention_budget(&f.basis, bytes));
    assert!(!VerifiedEventIndex::fits_cursor_retention_budget(
        &f.basis,
        Some(after),
        bytes - 1
    ));
    assert!(!VerifiedEventIndex::fits_cursor_retention_budget(
        &f.basis,
        Some(cursor(33, 0)),
        INDEX_BYTES
    ));
    assert!(!VerifiedEventIndex::fits_cursor_retention_budget(
        &f.basis,
        Some(after),
        0
    ));
    assert_eq!(f.store.count(), 0, "preflight performs no history I/O");
    for bound in [0, bytes - 1] {
        refuses(
            ready(VerifiedEventIndex::build_from_cursor_at(
                &f.store,
                &(),
                &f.basis,
                after,
                bound,
                &|| false,
            )),
            RefusalCode::ResourceBudgetExceeded,
        );
    }
    let exact = ready(VerifiedEventIndex::build_from_cursor_at(
        &f.store,
        &(),
        &f.basis,
        after,
        bytes,
        &|| false,
    ))
    .unwrap();
    assert_eq!(exact.retained_bytes(), bytes);
    assert_eq!(
        page(&f, &exact, Some(after), 100).unwrap(),
        f.page(Some(after), 100).unwrap()
    );
}

#[test]
fn suffix_integrity_requires_boundary_and_selected_payload_including_eof() {
    let mut f = Fixture::new();
    for _ in 0..3 {
        f.append(&[1]);
    }
    f.append(&[2]);
    let after = cursor(3, 0);
    for boundary in [2, 3] {
        for corrupt in [false, true] {
            f.store.fault(Some(batch_key(&f.heads[boundary])), corrupt);
            assert!(
                ready(VerifiedEventIndex::build_from_cursor_at(
                    &f.store,
                    &(),
                    &f.basis,
                    after,
                    INDEX_BYTES,
                    &|| false,
                ))
                .is_err()
            );
            f.store.fault(None, false);
            assert_eq!(
                page(&f, &build(&f, after), Some(after), 100)
                    .unwrap()
                    .events
                    .len(),
                2
            );
        }
    }
    let index = build(&f, after);
    let records = f.records(Some(after), history::Limits::DEFAULT).unwrap();
    let key = storage::body_key(
        storage::EVENT_NAMESPACE,
        f.basis.body().repository_id,
        records.last().unwrap().event_root,
    )
    .unwrap();
    for corrupt in [false, true] {
        f.store.fault(Some(key.clone()), corrupt);
        for after in [after, cursor(4, 1)] {
            refuses(
                page(&f, &index, Some(after), 100),
                if corrupt {
                    RefusalCode::EvidenceInvalid
                } else {
                    RefusalCode::EvidenceMissing
                },
            );
        }
        f.store.fault(None, false);
        assert!(
            page(&f, &index, Some(cursor(4, 1)), 100)
                .unwrap()
                .events
                .is_empty()
        );
        assert_eq!(
            page(&f, &index, Some(after), 100).unwrap(),
            f.page(Some(after), 100).unwrap()
        );
    }
}

#[test]
fn catch_up_preserves_suffix_coverage_across_mixed_new_edges() {
    let mut f = Fixture::new();
    for _ in 0..8 {
        f.append(&[1]);
    }
    f.append(&[2, 0]);
    let after = cursor(9, 0);
    let original = f.basis.clone();
    let prefix = build(&f, after);
    f.append(&[0, 3]);
    f.append_reference_empty(2);
    f.append(&[]);
    f.checkpoint();
    f.append(&[1]);
    f.store.reset();
    let index = ready(prefix.catch_up_at(&f.store, &(), &f.basis, INDEX_BYTES, &|| false))
        .unwrap()
        .unwrap();
    assert_eq!(
        f.store.count(),
        12,
        "five complete edges and two empty schemas"
    );
    assert_eq!(index.source_head(), f.basis.id());
    assert_eq!(index.coverage_start(), Some(9));
    let full = f.page(None, 100).unwrap();
    for event in full
        .events
        .iter()
        .filter(|row| row.cursor.repository_sequence >= 9)
    {
        for limit in 1..=5 {
            assert_eq!(
                page(&f, &index, Some(event.cursor), limit).unwrap(),
                f.page(Some(event.cursor), limit).unwrap()
            );
        }
    }
    for after in [None, Some(cursor(8, 0))] {
        refuses(page(&f, &index, after, 100), RefusalCode::EvidenceStale);
    }
    assert_eq!(
        ready(prefix.read_page_at(&f.store, &(), &original, Some(after), 100, &|| false))
            .unwrap()
            .events
            .len(),
        1
    );
}

#[test]
fn cancelled_suffix_build_page_and_extension_do_not_return_partial_coverage() {
    let mut f = Fixture::new();
    for _ in 0..8 {
        f.append(&[1]);
    }
    f.append(&[2]);
    f.append(&[1]);
    let after = cursor(9, 0);
    for stop in 0..=4 {
        f.store.reset();
        refuses(
            ready(VerifiedEventIndex::build_from_cursor_at(
                &f.store,
                &(),
                &f.basis,
                after,
                INDEX_BYTES,
                &|| f.store.count() >= stop,
            )),
            RefusalCode::CancellationInProgress,
        );
        assert_eq!(f.store.count(), stop);
    }
    let index = build(&f, after);
    let original = f.basis.clone();
    let expected = f.page(Some(after), 1).unwrap();
    for stop in 0..=2 {
        f.store.reset();
        refuses(
            ready(
                index.read_page_at(&f.store, &(), &f.basis, Some(after), 1, &|| {
                    f.store.count() >= stop
                }),
            ),
            RefusalCode::CancellationInProgress,
        );
        assert_eq!(f.store.count(), stop);
        assert_eq!(page(&f, &index, Some(after), 1).unwrap(), expected);
    }
    f.append(&[1]);
    f.checkpoint();
    for stop in 0..=4 {
        f.store.reset();
        refuses(
            ready(
                index.catch_up_at(&f.store, &(), &f.basis, INDEX_BYTES, &|| {
                    f.store.count() >= stop
                }),
            ),
            RefusalCode::CancellationInProgress,
        );
        assert_eq!(f.store.count(), stop);
        assert_eq!(index.source_head(), original.id());
        assert_eq!(index.coverage_start(), Some(9));
    }
    let extended = ready(index.catch_up_at(&f.store, &(), &f.basis, INDEX_BYTES, &|| false))
        .unwrap()
        .unwrap();
    assert_eq!(
        page(&f, &extended, Some(after), 100).unwrap(),
        f.page(Some(after), 100).unwrap()
    );
    assert_eq!(
        ready(index.read_page_at(&f.store, &(), &original, Some(after), 1, &|| false)).unwrap(),
        expected
    );
}

#[test]
fn suffix_metadata_cannot_cross_store_or_head_bindings() {
    let mut f = Fixture::new();
    f.append(&[1, 2]);
    let after = cursor(2, 0);
    let original = f.basis.clone();
    let index = build(&f, after);
    let foreign = Fixture::with_instance(StoreInstanceId::from_raw(0x987));
    f.append(&[1]);
    let forged = PublicationBasis::new(original.id(), f.basis.body().clone());
    let mut body = original.body().clone();
    body.repository_id = RepositoryId::from_bytes([0x32; 16]);
    let foreign_basis = PublicationBasis::new(authority_head_identity(&body).unwrap(), body);
    f.store.reset();
    refuses(page(&f, &index, Some(after), 1), RefusalCode::EvidenceStale);
    refuses(
        ready(index.read_page_at(&f.store, &(), &forged, Some(after), 1, &|| false)),
        RefusalCode::EvidenceInvalid,
    );
    refuses(
        ready(index.read_page_at(&f.store, &(), &foreign_basis, Some(after), 1, &|| false)),
        RefusalCode::EvidenceInvalid,
    );
    refuses(
        ready(index.read_page_at(&foreign.store, &(), &original, Some(after), 1, &|| false)),
        RefusalCode::EvidenceInvalid,
    );
    assert_eq!(f.store.count(), 0);
    assert_eq!(foreign.store.count(), 0);
    assert_eq!(
        ready(index.read_page_at(&f.store, &(), &original, Some(after), 1, &|| false))
            .unwrap()
            .events
            .len(),
        1
    );
    let rebuilt = build(&f, after);
    assert_eq!(
        page(&f, &rebuilt, Some(after), 100).unwrap(),
        f.page(Some(after), 100).unwrap()
    );
}

#[test]
fn suffix_extension_accounts_for_full_boundary_batch_and_non_event_edges() {
    let mut f = Fixture::new();
    for _ in 0..8 {
        f.append(&[1]);
    }
    f.append(&[0, 0, 1]);
    f.append(&[]);
    f.checkpoint();
    let after = cursor(11, 0);
    let receipt = ready(history::read_verified_records(
        &f.store,
        &(),
        &f.basis,
        Some(after),
        history::Limits::DEFAULT,
        &|| false,
    ))
    .unwrap();
    assert_eq!(receipt.rows.len(), 1);
    assert_eq!(
        receipt.examined_batches, 3,
        "boundary, refusal and checkpoint"
    );
    assert_eq!(
        receipt.examined_records, 3,
        "all RCRs in the boundary microbatch"
    );
    let suffix = build(&f, after);
    let complete = ready(VerifiedEventIndex::build_at(
        &f.store,
        &(),
        &f.basis,
        INDEX_BYTES,
        &|| false,
    ))
    .unwrap();
    f.append(&[0, 1]);
    let exact = history::Limits {
        batches: 4,
        records: 5,
    };
    for limits in [
        history::Limits {
            batches: 3,
            ..exact
        },
        history::Limits {
            records: 4,
            ..exact
        },
    ] {
        f.store.reset();
        refuses(
            ready(suffix.catch_up_with_limits(
                &f.store,
                &(),
                &f.basis,
                INDEX_BYTES,
                limits,
                &|| false,
            )),
            RefusalCode::ResourceBudgetExceeded,
        );
        assert_eq!(
            f.store.count(),
            0,
            "the retained verification receipt is charged before I/O"
        );
    }
    f.store.reset();
    let extended =
        ready(suffix.catch_up_with_limits(&f.store, &(), &f.basis, INDEX_BYTES, exact, &|| false))
            .unwrap()
            .unwrap();
    assert_eq!(
        f.store.count(),
        3,
        "new edge and its referenced empty body only"
    );
    assert_eq!(extended.coverage_start(), Some(11));
    assert_eq!(
        page(&f, &extended, Some(after), 100).unwrap(),
        f.page(Some(after), 100).unwrap()
    );
    f.store.reset();
    refuses(
        ready(
            complete.catch_up_with_limits(&f.store, &(), &f.basis, INDEX_BYTES, exact, &|| false),
        ),
        RefusalCode::ResourceBudgetExceeded,
    );
    assert_eq!(
        f.store.count(),
        0,
        "a complete index must still charge its older prefix"
    );
}
