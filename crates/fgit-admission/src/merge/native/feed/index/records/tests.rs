use super::*;
use fgit_types::{
    CANONICAL_CODEC_VERSION, Digest, DigestAlgorithmId, DigestBytes, PolicyEpoch, TxId,
};
use std::cell::Cell;

fn row(sequence: u64) -> PageRecord {
    let algorithm = DigestAlgorithmId::try_new(0xfff1).unwrap();
    let digest = DigestBytes::try_new(&[1; 32]).unwrap();
    PageRecord {
        sequence,
        tx_id: TxId::from_digest(algorithm, CANONICAL_CODEC_VERSION, digest),
        policy_epoch: PolicyEpoch::FIRST,
        event_root: Digest::new(algorithm, digest),
    }
}

fn input(count: usize) -> Vec<PageRecord> {
    (0..count).map(|index| row(index as u64 * 2 + 1)).collect()
}

fn build(rows: &[PageRecord]) -> RecordIndex {
    RecordIndex::append(None, rows.iter().copied(), rows.len(), &|| false).unwrap()
}

fn assert_refusal<T>(result: Result<T, AdmissionError>, code: RefusalCode) {
    assert!(
        matches!(result, Err(AdmissionError::AsyncProjectionUnavailable(actual)) if actual == code)
    );
}

fn leaf_at(index: &RecordIndex, sequence: u64) -> &Arc<Tree> {
    let root = index
        .forest
        .partition_point(|tree| tree.last_sequence < sequence);
    let mut tree = &index.forest[root];
    loop {
        match &tree.contents {
            Contents::Leaf(_) => return tree,
            Contents::Branch { left, right } => {
                tree = if sequence <= left.last_sequence {
                    left
                } else {
                    right
                };
            }
        }
    }
}

#[test]
fn exact_seek_and_iteration_cross_every_block_and_binary_carry() {
    for count in [0, 1, 255, 256, 257, 511, 512, 513, 1023, 1024, 1025, 2049] {
        let rows = input(count);
        let index = build(&rows);
        assert_eq!(index.iter_from(None).unwrap().collect::<Vec<_>>(), rows);
        for (position, record) in rows.iter().enumerate() {
            assert_eq!(
                index
                    .iter_from(Some(record.sequence))
                    .unwrap()
                    .take(17)
                    .collect::<Vec<_>>(),
                rows[position..]
                    .iter()
                    .take(17)
                    .copied()
                    .collect::<Vec<_>>(),
                "count={count}, position={position}",
            );
            // Sequence gaps represent omitted empty commits, not valid cursors.
            assert_refusal(
                index.iter_from(Some(record.sequence + 1)),
                RefusalCode::EvidenceStale,
            );
        }
        assert_refusal(index.iter_from(Some(0)), RefusalCode::EvidenceStale);
        assert_refusal(index.iter_from(Some(u64::MAX)), RefusalCode::EvidenceStale);
    }
}

#[test]
fn appends_share_old_full_blocks_and_preserve_every_prior_view() {
    let rows = input(2049);
    let mut index = RecordIndex::default();
    let mut snapshots = Vec::new();
    for (position, record) in rows.iter().enumerate() {
        let next =
            RecordIndex::append(Some(&index), std::iter::once(*record), 1, &|| false).unwrap();
        for block in 0..index.len() / BLOCK_ROWS {
            let sequence = rows[block * BLOCK_ROWS].sequence;
            assert!(Arc::ptr_eq(
                leaf_at(&index, sequence),
                leaf_at(&next, sequence)
            ));
        }
        if [255, 256, 511, 512, 1023, 1024].contains(&position) {
            snapshots.push(index);
        }
        index = next;
    }
    assert_eq!(index.iter_from(None).unwrap().collect::<Vec<_>>(), rows);
    for snapshot in snapshots {
        assert_eq!(
            snapshot.iter_from(None).unwrap().collect::<Vec<_>>(),
            rows[..snapshot.len()]
        );
        assert_eq!(
            snapshot.retained_bytes(),
            build(&rows[..snapshot.len()]).retained_bytes()
        );
    }
}

fn allocation_bytes(index: &RecordIndex) -> usize {
    fn tree_bytes(tree: &Tree) -> usize {
        std::mem::size_of::<Tree>()
            + ALLOCATION_ALLOWANCE
            + match &tree.contents {
                Contents::Leaf(rows) => {
                    rows.len() * std::mem::size_of::<PageRecord>() + ALLOCATION_ALLOWANCE
                }
                Contents::Branch { left, right } => tree_bytes(left) + tree_bytes(right),
            }
    }
    index.forest.len() * std::mem::size_of::<Arc<Tree>>()
        + usize::from(!index.forest.is_empty()) * ALLOCATION_ALLOWANCE
        + index.tail.len() * std::mem::size_of::<PageRecord>()
        + usize::from(!index.tail.is_empty()) * ALLOCATION_ALLOWANCE
        + index
            .forest
            .iter()
            .map(|tree| tree_bytes(tree))
            .sum::<usize>()
}

#[test]
fn custody_charges_every_reachable_allocation_across_promotions_and_carries() {
    for count in [0, 1, 255, 256, 257, 511, 512, 513, 1023, 1024, 1025, 65_536] {
        let rows = input(count);
        let index = build(&rows);
        assert_eq!(
            index.retained_bytes(),
            allocation_bytes(&index),
            "count={count}"
        );
        assert_eq!(
            index.retained_bytes(),
            RecordIndex::bytes_for_rows(count).unwrap()
        );
        let unchanged =
            RecordIndex::append(Some(&index), std::iter::empty(), 0, &|| false).unwrap();
        assert_eq!(unchanged.retained_bytes(), index.retained_bytes());
        assert_eq!(allocation_bytes(&unchanged), allocation_bytes(&index));
    }
    assert_refusal(
        RecordIndex::bytes_for_rows(65_537),
        RefusalCode::ResourceBudgetExceeded,
    );
    assert_refusal(
        RecordIndex::bytes_for_rows(usize::MAX),
        RefusalCode::ResourceBudgetExceeded,
    );
}

#[test]
fn extending_a_long_prefix_copies_bounded_work_and_keeps_cancellation() {
    let rows = input(32_769);
    let original = build(&rows[..32_768]);
    let polls = Cell::new(0);
    let observe = || {
        polls.set(polls.get() + 1);
        false
    };
    let next =
        RecordIndex::append(Some(&original), std::iter::once(rows[32_768]), 1, &observe).unwrap();
    assert!(
        polls.get() < 16,
        "one new row must not walk 32,768 retained rows"
    );
    assert!(Arc::ptr_eq(&original.forest[0], &next.forest[0]));
    assert_eq!(next.tail.as_ref(), &rows[32_768..]);
    for stop in 0..polls.get() {
        let seen = Cell::new(0);
        let cancelled = || {
            let position = seen.get();
            seen.set(position + 1);
            position == stop
        };
        assert_refusal(
            RecordIndex::append(
                Some(&original),
                std::iter::once(rows[32_768]),
                1,
                &cancelled,
            ),
            RefusalCode::CancellationInProgress,
        );
    }
    assert_eq!(
        original.iter_from(None).unwrap().collect::<Vec<_>>(),
        rows[..32_768]
    );
}

#[test]
fn cancellation_at_every_tail_copy_and_tree_carry_retains_the_original_snapshot() {
    let rows = input(1025);
    let original = build(&rows[..1023]);
    let polls = Cell::new(0);
    let next = RecordIndex::append(Some(&original), rows[1023..].iter().copied(), 2, &|| {
        polls.set(polls.get() + 1);
        false
    })
    .unwrap();
    assert_eq!(next.iter_from(None).unwrap().collect::<Vec<_>>(), rows);
    for stop in 0..polls.get() {
        let seen = Cell::new(0);
        assert_refusal(
            RecordIndex::append(Some(&original), rows[1023..].iter().copied(), 2, &|| {
                let position = seen.get();
                seen.set(position + 1);
                position == stop
            }),
            RefusalCode::CancellationInProgress,
        );
    }
    assert_eq!(
        original.iter_from(None).unwrap().collect::<Vec<_>>(),
        rows[..1023]
    );
}

#[test]
fn invalid_append_shapes_refuse_without_changing_the_prefix() {
    let original = build(&input(257));
    for additions in [
        vec![row(0)],
        vec![row(513)],
        vec![row(515), row(515)],
        vec![row(517), row(515)],
    ] {
        assert_refusal(
            RecordIndex::append(
                Some(&original),
                additions.iter().copied(),
                additions.len(),
                &|| false,
            ),
            RefusalCode::EvidenceInvalid,
        );
    }
    assert_refusal(
        RecordIndex::append(Some(&original), std::iter::empty(), 1, &|| false),
        RefusalCode::EvidenceInvalid,
    );
    assert_refusal(
        RecordIndex::append(Some(&original), std::iter::once(row(515)), 0, &|| false),
        RefusalCode::EvidenceInvalid,
    );
    assert_refusal(
        RecordIndex::append(Some(&original), std::iter::empty(), usize::MAX, &|| false),
        RefusalCode::ResourceBudgetExceeded,
    );
    assert_eq!(
        original.iter_from(None).unwrap().collect::<Vec<_>>(),
        input(257)
    );
}
