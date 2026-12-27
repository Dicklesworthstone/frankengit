//! FG-038b: unknown shapes, sparse publications, incomplete histories and cancellation.
use super::*;
use fgit_forge::bisection::{
    ProbeObservation, RefTargetPredicate, execute_bisection_with_control,
    search_published_positions,
};
use fgit_types::{GitOid, GitOidSha1};
use std::cell::Cell;

fn seq(value: u64) -> DecisionSequence {
    DecisionSequence::try_new(value).unwrap()
}
fn range(first: u64, last: u64) -> BisectionRange {
    BisectionRange::new(seq(first), seq(last)).unwrap()
}
fn observation(value: bool) -> ProbeObservation {
    ProbeObservation {
        outcome: Ok(if value {
            PredicateOutcome::Satisfied
        } else {
            PredicateOutcome::Unsatisfied
        }),
        head_id: fake_head_id(1),
        policy_epoch: PolicyEpoch::FIRST,
        replayed_batches: 1,
    }
}

#[test]
fn segmented_search_never_skips_transient_matches_and_matches_linear_oracle() {
    for bits in 0_u64..256 {
        check_pattern(&(0..8).map(|bit| bits & (1 << bit) != 0).collect::<Vec<_>>());
    }
    let mut random = 0x891ae747d94be155_u64;
    for _ in 0..128 {
        let values: Vec<_> = (0..97)
            .map(|_| {
                random ^= random << 13;
                random ^= random >> 7;
                random ^= random << 17;
                random.trailing_zeros() >= 4
            })
            .collect();
        check_pattern(&values);
    }
}
fn check_pattern(values: &[bool]) {
    let target = GitOid::from(GitOidSha1::from_bytes([1; 20]));
    let other = GitOid::from(GitOidSha1::from_bytes([2; 20]));
    let mut history = create_test_history(values.len() as u64, None);
    for (batch, value) in history.iter_mut().zip(values) {
        batch.ref_updates = vec![(
            b"refs/heads/main".to_vec(),
            Some(if *value { target } else { other }),
        )];
    }
    let head = dummy_head_body(test_repo_id(), values.len() as u64);
    let refs = BTreeMap::new();
    let context = BisectionContext {
        head_id: fake_head_id(values.len() as u8),
        head_body: &head,
        available_capsules: &[],
        historical_batches: &history,
        base_refs: &refs,
        disclosure_policy: None,
        snapshot_limits: SnapshotLimits::default(),
    };
    let predicate = RefTargetPredicate {
        reference_name: b"refs/heads/main".to_vec(),
        expected_oid: target,
    };
    let expected = values
        .iter()
        .position(|value| *value)
        .map(|i| seq(i as u64 + 1));
    assert_eq!(
        linear_scan_oracle(range(1, values.len() as u64), &predicate, &context)
            .unwrap()
            .0,
        expected
    );
    for segment_size in [0, 1, 2, 5, 128, usize::MAX] {
        let shape = MonotonicityShape::BoundedSegmented {
            segment_size,
            max_steps: values.len(),
        };
        let found = execute_bisection(range(1, values.len() as u64), shape, &predicate, &context);
        assert_eq!(
            found.transition_found, expected,
            "pattern={values:?} segment={segment_size}"
        );
        assert!(!matches!(
            found.termination,
            BisectionTermination::Refused { .. }
        ));
        assert_eq!(
            found.steps_taken,
            expected.map_or(values.len(), |at| at.get() as usize)
        );
        assert!(
            found
                .probes
                .windows(2)
                .all(|pair| pair[0].sequence.get() + 1 == pair[1].sequence.get())
        );
    }
}

#[test]
fn sparse_domain_probes_only_published_batch_endpoints_including_u64_max() {
    let positions = [seq(5), seq(19), seq(u64::MAX)];
    for shape in [
        MonotonicityShape::GuaranteedMonotone {
            expected_direction: Some(TransitionDirection::UnsatisfiedToSatisfied),
        },
        MonotonicityShape::BoundedSegmented {
            segment_size: usize::MAX,
            max_steps: 3,
        },
        MonotonicityShape::LinearOnly { max_steps: 3 },
    ] {
        let report = search_published_positions(
            test_repo_id(),
            range(5, u64::MAX),
            shape,
            &positions,
            |position| {
                assert!(positions.contains(&position));
                Ok(observation(position.get() >= 19))
            },
            &mut || true,
        );
        assert_eq!(report.transition_found, Some(seq(19)));
        assert!(
            report
                .probes
                .iter()
                .all(|probe| positions.contains(&probe.sequence))
        );
    }
    for positions in [
        vec![],
        vec![seq(5)],
        vec![seq(5), seq(5), seq(19)],
        vec![seq(19), seq(5)],
    ] {
        let report = search_published_positions(
            test_repo_id(),
            range(5, 19),
            MonotonicityShape::LinearOnly { max_steps: 10 },
            &positions,
            |_| panic!("invalid domain must not be read"),
            &mut || true,
        );
        assert!(matches!(
            report.termination,
            BisectionTermination::Refused {
                reason: BisectionRefusal::AmbiguousRange { .. }
            }
        ));
    }
}

#[test]
fn declared_monotonicity_is_an_assumption_not_sampling_evidence() {
    let positions: Vec<_> = (1..=17).map(seq).collect();
    let values: Vec<_> = (1..=17).map(|i| i == 2 || i == 17).collect();
    let search = |shape| {
        search_published_positions(
            test_repo_id(),
            range(1, 17),
            shape,
            &positions,
            |at| Ok(observation(values[at.get() as usize - 1])),
            &mut || true,
        )
    };
    let conditional = search(MonotonicityShape::GuaranteedMonotone {
        expected_direction: Some(TransitionDirection::UnsatisfiedToSatisfied),
    });
    let exact = search(MonotonicityShape::LinearOnly { max_steps: 17 });
    assert_eq!(conditional.transition_found, Some(seq(17)));
    assert_eq!(exact.transition_found, Some(seq(2)));
    assert!(matches!(
        conditional.monotonicity_shape,
        MonotonicityShape::GuaranteedMonotone { .. }
    ));
    assert_ne!(conditional.receipt_digest, exact.receipt_digest);
}

#[test]
fn snapshot_absence_corruption_and_atomic_interiors_have_typed_refusals() {
    let head = dummy_head_body(test_repo_id(), 3);
    let refs = BTreeMap::new();
    let mut history = create_test_history(3, None);
    let project_at = |head: &RepositoryAuthorityHeadBody, id, history: &[HistoricalBatch], at| {
        BisectionContext {
            head_id: fake_head_id(id),
            head_body: head,
            available_capsules: &[],
            historical_batches: history,
            base_refs: &refs,
            disclosure_policy: None,
            snapshot_limits: SnapshotLimits::default(),
        }
        .project_sequence(seq(at))
    };
    let project = |history: &[HistoricalBatch], at| project_at(&head, 3, history, at);
    assert!(project(&history, 2).is_ok());
    assert!(project(&history, 3).is_ok());
    // The selected head must be the one that this history ends with: its last commit, its
    // generation and its identity.
    let mut no_commit = head.clone();
    no_commit.latest_committed_rcr_id = None;
    let mut other_commit = head.clone();
    other_commit.latest_committed_rcr_id = Some(fake_commit_id(2));
    let mut other_generation = head.clone();
    other_generation.generation = HeadGeneration::try_new(4).unwrap();
    for (other_head, id) in [
        (&no_commit, 3),
        (&other_commit, 3),
        (&other_generation, 3),
        (&head, 4),
    ] {
        assert!(matches!(
            project_at(other_head, id, &history, 3),
            Err(BisectionRefusal::CorruptSnapshot { sequence: 3, .. })
        ));
    }
    assert!(matches!(
        project(&history, 4),
        Err(BisectionRefusal::MissingPosition { sequence: 4 })
    ));
    let removed = history.remove(1);
    assert!(matches!(
        project(&history, 2),
        Err(BisectionRefusal::MissingPosition { sequence: 2 })
    ));
    history.insert(1, removed);
    history[1].batch.repository_id = RepositoryId::from_bytes([9; 16]);
    assert!(matches!(
        project(&history, 2),
        Err(BisectionRefusal::CorruptSnapshot { sequence: 2, .. })
    ));
    history[1].batch.repository_id = test_repo_id();
    // One batch that decides positions 2 and 3 publishes the head of position 3.
    let third = history.pop().unwrap();
    history[1].batch.decisions.extend(third.batch.decisions);
    history[1].resulting_head_id = third.resulting_head_id;
    history[1].resulting_head_generation = third.resulting_head_generation;
    assert!(matches!(
        project(&history, 2),
        Err(BisectionRefusal::AmbiguousRange { .. })
    ));
    assert!(project(&history, 3).is_ok());
}

#[test]
fn cancellation_and_probe_exhaustion_cannot_become_a_no_match_answer() {
    let positions = [seq(1), seq(2)];
    for stop_at in 0..=4 {
        let checks = Cell::new(0);
        let reads = Cell::new(0);
        let report = search_published_positions(
            test_repo_id(),
            range(1, 2),
            MonotonicityShape::LinearOnly { max_steps: 2 },
            &positions,
            |at| {
                reads.set(reads.get() + 1);
                Ok(observation(at.get() == 2))
            },
            &mut || {
                let count = checks.get();
                checks.set(count + 1);
                count < stop_at
            },
        );
        if stop_at == 4 {
            assert_eq!(report.transition_found, Some(seq(2)));
        } else {
            assert!(matches!(
                report.termination,
                BisectionTermination::Refused {
                    reason: BisectionRefusal::Cancelled { .. }
                }
            ));
            assert!(report.transition_found.is_none());
        }
        assert!(reads.get() <= 2);
    }
    let report = search_published_positions(
        test_repo_id(),
        range(1, 2),
        MonotonicityShape::LinearOnly { max_steps: 1 },
        &positions,
        |_| Ok(observation(false)),
        &mut || true,
    );
    assert!(matches!(
        report.termination,
        BisectionTermination::Refused {
            reason: BisectionRefusal::BudgetExhausted {
                steps_taken: 1,
                max_budget: 1
            }
        }
    ));
    let history = create_test_history(2, None);
    let head = dummy_head_body(test_repo_id(), 2);
    let refs = BTreeMap::new();
    let context = BisectionContext {
        head_id: fake_head_id(2),
        head_body: &head,
        available_capsules: &[],
        historical_batches: &history,
        base_refs: &refs,
        disclosure_policy: None,
        snapshot_limits: SnapshotLimits::default(),
    };
    let predicate = |_: &ForgeSnapshot| Ok::<_, String>(PredicateOutcome::Satisfied);
    let stopped = execute_bisection_with_control(
        range(1, 2),
        MonotonicityShape::LinearOnly { max_steps: 2 },
        &predicate,
        &context,
        &mut || false,
    );
    assert!(matches!(
        stopped.termination,
        BisectionTermination::Refused {
            reason: BisectionRefusal::Cancelled { sequence: 1 }
        }
    ));
    assert!(stopped.probes.is_empty());
}

fn ref_history(values: &[bool]) -> (Vec<HistoricalBatch>, RefTargetPredicate) {
    let target = GitOid::from(GitOidSha1::from_bytes([0x11; 20]));
    let other = GitOid::from(GitOidSha1::from_bytes([0x22; 20]));
    let mut history = create_test_history(values.len() as u64, None);
    for (batch, value) in history.iter_mut().zip(values) {
        batch.ref_updates = vec![(
            b"refs/heads/main".to_vec(),
            Some(if *value { target } else { other }),
        )];
    }
    (
        history,
        RefTargetPredicate {
            reference_name: b"refs/heads/main".to_vec(),
            expected_oid: target,
        },
    )
}

#[test]
fn execute_bisection_refuses_missing_position_corrupt_snapshot_and_ambiguous_range_with_permitted_twins()
 {
    use fgit_chronicle::{BackupProfile, RepositoryCapsuleBody};
    use fgit_forge::snapshot::CandidateCapsule;
    use fgit_types::RepositoryCapsuleId;

    let (base_history, predicate) = ref_history(&[false, false, true, true]);
    let head = dummy_head_body(test_repo_id(), 4);
    let refs = BTreeMap::new();
    let run = |history: &[HistoricalBatch],
               capsules: &[CandidateCapsule],
               search_range: BisectionRange,
               shape: MonotonicityShape| {
        let context = BisectionContext {
            head_id: fake_head_id(4),
            head_body: &head,
            available_capsules: capsules,
            historical_batches: history,
            base_refs: &refs,
            disclosure_policy: None,
            snapshot_limits: SnapshotLimits::default(),
        };
        let receipt = execute_bisection(search_range, shape, &predicate, &context);
        assert_eq!(
            receipt.receipt_digest,
            BisectionReceipt::compute_digest(
                receipt.repository_id,
                &receipt.range,
                &receipt.monotonicity_shape,
                receipt.steps_taken,
                receipt.transition_found,
                &receipt.termination,
                &receipt.probes,
            ),
            "every receipt must match its canonical recomputed digest"
        );
        receipt
    };

    // Permitted twin: intact history converges at sequence 3 under both monotone and linear shapes.
    let monotone = MonotonicityShape::GuaranteedMonotone {
        expected_direction: Some(TransitionDirection::UnsatisfiedToSatisfied),
    };
    let linear = MonotonicityShape::LinearOnly { max_steps: 10 };
    for shape in [monotone, linear] {
        let ok = run(&base_history, &[], range(1, 4), shape);
        assert_eq!(ok.transition_found, Some(seq(3)));
        assert_eq!(
            ok.termination,
            BisectionTermination::Converged {
                transition_sequence: seq(3),
            }
        );
    }

    // 1. MissingPosition (range extends ahead of authority head): refused with no guessed answer.
    let ahead = run(&base_history, &[], range(1, 5), monotone);
    assert_eq!(ahead.transition_found, None);
    assert!(matches!(
        ahead.termination,
        BisectionTermination::Refused {
            reason: BisectionRefusal::MissingPosition { sequence: 5 }
        }
    ));

    // 2. Interior gap in history: refused on both monotone and linear shapes. The linear scan meets
    //    the missing position itself. The monotone search probes the far end first, and that state
    //    cannot be rebuilt without the missing decision.
    let mut gapped = base_history.clone();
    gapped.remove(1); // removes seq 2
    let missing = run(&gapped, &[], range(1, 4), linear);
    assert_eq!(missing.transition_found, None);
    assert!(matches!(
        missing.termination,
        BisectionTermination::Refused {
            reason: BisectionRefusal::MissingPosition { sequence: 2 }
        }
    ));
    let beyond_gap = run(&gapped, &[], range(1, 4), monotone);
    assert_eq!(beyond_gap.transition_found, None);
    let BisectionTermination::Refused {
        reason:
            BisectionRefusal::CorruptSnapshot {
                sequence: 4,
                reason,
            },
    } = &beyond_gap.termination
    else {
        panic!(
            "a gap before the probed state must be refused: {:?}",
            beyond_gap.termination
        );
    };
    assert!(reason.contains("decision gap"), "{reason}");

    // 3. CorruptSnapshot (foreign repository batch).
    let mut foreign_batch = base_history.clone();
    foreign_batch[2].batch.repository_id = RepositoryId::from_bytes([0x99; 16]);
    let corrupt_batch = run(&foreign_batch, &[], range(1, 4), monotone);
    assert_eq!(corrupt_batch.transition_found, None);
    assert!(matches!(
        corrupt_batch.termination,
        BisectionTermination::Refused {
            reason: BisectionRefusal::CorruptSnapshot { sequence: 1, .. }
        }
    ));

    // 4. CorruptSnapshot (foreign repository checkpoint capsule).
    let foreign_capsule = CandidateCapsule {
        capsule_id: RepositoryCapsuleId::from_digest(
            DigestAlgorithmId::try_new(1).unwrap(),
            CodecVersion::new(1, 0),
            DigestBytes::try_new(&[0x77; 32]).unwrap(),
        ),
        capsule: RepositoryCapsuleBody {
            repository_id: RepositoryId::from_bytes([0x88; 16]),
            head_id: fake_head_id(2),
            head_generation: HeadGeneration::try_new(2).unwrap(),
            predecessor_capsule_id: None,
            decision_tail_id: Some(fake_batch_id(2)),
            latest_decision_sequence: Some(seq(2)),
            latest_committed_rcr_id: Some(fake_commit_id(2)),
            latest_repository_sequence: None,
            ref_root: fake_digest(0x11),
            forge_position_root: fake_digest(0x22),
            object_closure_root: fake_digest(0x31),
            segment_manifest_root: fake_digest(0x32),
            retention_root: fake_digest(0x33),
            configuration_root: fake_digest(0x66),
            policy_epoch: PolicyEpoch::try_new(1).unwrap(),
            format_registry_epoch: RegistryEpoch::try_new(1).unwrap(),
            outcome_index_checkpoint_root: None,
            backup_profile: BackupProfile::FullClosure,
        },
        refs: BTreeMap::new(),
        pull_requests: BTreeMap::new(),
    };
    let corrupt_capsule = run(&base_history, &[foreign_capsule], range(1, 4), monotone);
    assert_eq!(corrupt_capsule.transition_found, None);
    assert!(matches!(
        corrupt_capsule.termination,
        BisectionTermination::Refused {
            reason: BisectionRefusal::CorruptSnapshot { sequence: 1, .. }
        }
    ));

    // 5. CorruptSnapshot (batch decision sequence header mismatch / non-increasing decisions).
    let mut bad_order = base_history.clone();
    bad_order[1].batch.first_decision_sequence = seq(9);
    let corrupt_order = run(&bad_order, &[], range(1, 4), linear);
    assert_eq!(corrupt_order.transition_found, None);
    assert!(matches!(
        corrupt_order.termination,
        BisectionTermination::Refused {
            reason: BisectionRefusal::CorruptSnapshot { sequence: 1, .. }
        }
    ));

    // 6. AmbiguousRange (atomic batch containing decisions 2 and 3; probing seq 2 refuses).
    let mut atomic = base_history;
    let batch3 = atomic.remove(2);
    atomic[1].batch.decisions.extend(batch3.batch.decisions);
    let ambiguous = run(&atomic, &[], range(1, 4), linear);
    assert_eq!(ambiguous.transition_found, None);
    assert!(matches!(
        ambiguous.termination,
        BisectionTermination::Refused {
            reason: BisectionRefusal::AmbiguousRange { .. }
        }
    ));

    // Distinct refusal receipts cannot collide on digest.
    assert_ne!(ahead.receipt_digest, corrupt_batch.receipt_digest);
    assert_ne!(corrupt_batch.receipt_digest, ambiguous.receipt_digest);
}

#[test]
fn satisfied_to_unsatisfied_monotone_matches_oracle_across_all_flips_and_uniform_boundaries() {
    let total = 30usize;
    let direction = MonotonicityShape::GuaranteedMonotone {
        expected_direction: Some(TransitionDirection::SatisfiedToUnsatisfied),
    };
    let max_budget = logarithmic_probe_budget(total as u64);

    // 1. Uniformly Satisfied across [1..=30] -> NoTransition (never Converged!).
    let (all_sat_history, predicate) = ref_history(&vec![true; total]);
    let head = dummy_head_body(test_repo_id(), total as u64);
    let refs = BTreeMap::new();
    let all_sat_ctx = BisectionContext {
        head_id: fake_head_id(total as u8),
        head_body: &head,
        available_capsules: &[],
        historical_batches: &all_sat_history,
        base_refs: &refs,
        disclosure_policy: None,
        snapshot_limits: SnapshotLimits::default(),
    };
    let uniform_sat =
        execute_bisection(range(1, total as u64), direction, &predicate, &all_sat_ctx);
    assert_eq!(uniform_sat.transition_found, None);
    assert_eq!(
        uniform_sat.termination,
        BisectionTermination::NoTransition {
            uniform_outcome: PredicateOutcome::Satisfied,
        }
    );
    // Singleton [1..=1] Satisfied under SatisfiedToUnsatisfied -> NoTransition as well.
    let single_sat = execute_bisection(range(1, 1), direction, &predicate, &all_sat_ctx);
    assert_eq!(single_sat.transition_found, None);
    assert_eq!(
        single_sat.termination,
        BisectionTermination::NoTransition {
            uniform_outcome: PredicateOutcome::Satisfied,
        }
    );

    // 2. Uniformly Unsatisfied across [1..=30] (flip at position 1) -> Converged at 1.
    let (all_unsat_history, predicate) = ref_history(&vec![false; total]);
    let all_unsat_ctx = BisectionContext {
        head_id: fake_head_id(total as u8),
        head_body: &head,
        available_capsules: &[],
        historical_batches: &all_unsat_history,
        base_refs: &refs,
        disclosure_policy: None,
        snapshot_limits: SnapshotLimits::default(),
    };
    let uniform_unsat = execute_bisection(
        range(1, total as u64),
        direction,
        &predicate,
        &all_unsat_ctx,
    );
    assert_eq!(uniform_unsat.transition_found, Some(seq(1)));
    assert_eq!(
        uniform_unsat.termination,
        BisectionTermination::Converged {
            transition_sequence: seq(1),
        }
    );
    let single_unsat = execute_bisection(range(1, 1), direction, &predicate, &all_unsat_ctx);
    assert_eq!(single_unsat.transition_found, Some(seq(1)));

    // 3. Every flip position 2..=30 (true for 1..flip, false for flip..=30) matches reverse linear oracle.
    for flip in 2..=total {
        let values: Vec<bool> = (1..=total).map(|pos| pos < flip).collect();
        let (history, predicate) = ref_history(&values);
        let context = BisectionContext {
            head_id: fake_head_id(total as u8),
            head_body: &head,
            available_capsules: &[],
            historical_batches: &history,
            base_refs: &refs,
            disclosure_policy: None,
            snapshot_limits: SnapshotLimits::default(),
        };
        let (_, outcomes) =
            linear_scan_oracle(range(1, total as u64), &predicate, &context).unwrap();
        let oracle_first_unsat = outcomes
            .iter()
            .position(PredicateOutcome::is_unsatisfied)
            .map(|idx| seq(idx as u64 + 1));
        assert_eq!(oracle_first_unsat, Some(seq(flip as u64)));

        for shape in [
            direction,
            MonotonicityShape::GuaranteedMonotone {
                expected_direction: None,
            },
        ] {
            let receipt = execute_bisection(range(1, total as u64), shape, &predicate, &context);
            assert_eq!(
                receipt.transition_found, oracle_first_unsat,
                "SatisfiedToUnsatisfied must match oracle for flip={flip} shape={shape:?}"
            );
            assert!(
                receipt.steps_taken <= max_budget,
                "steps {} exceeded log bound {max_budget}",
                receipt.steps_taken
            );
        }
    }

    // 4. Contradictory Unsatisfied -> Satisfied under SatisfiedToUnsatisfied refuses NonMonotoneDetected.
    let values: Vec<bool> = (1..=total).map(|pos| pos >= 12).collect();
    let (rev_history, predicate) = ref_history(&values);
    let rev_ctx = BisectionContext {
        head_id: fake_head_id(total as u8),
        head_body: &head,
        available_capsules: &[],
        historical_batches: &rev_history,
        base_refs: &refs,
        disclosure_policy: None,
        snapshot_limits: SnapshotLimits::default(),
    };
    let refused = execute_bisection(range(1, total as u64), direction, &predicate, &rev_ctx);
    assert_eq!(refused.transition_found, None);
    assert!(matches!(
        refused.termination,
        BisectionTermination::Refused {
            reason: BisectionRefusal::NonMonotoneDetected { sequence: 1, .. }
        }
    ));
}

#[test]
fn declared_monotone_over_random_and_multi_flip_histories_documents_conditional_semantics() {
    let refs = BTreeMap::new();
    let mut state = 0x517cc1b727220a95_u64;
    let mut saw_boundary_refusal = 0usize;
    let mut saw_interior_divergence = 0usize;
    let mut saw_multi_flip_exhaustive_exact = 0usize;

    let mut patterns: Vec<Vec<bool>> = vec![
        // Zero flips
        vec![false; 17],
        vec![true; 17],
        // Single flip
        (1..=17).map(|i| i >= 9).collect(),
        // Adversarial multi-flip: transient spike at seq 2, false across middle, true at end
        (1..=17).map(|i| i == 2 || i == 17).collect(),
        // Adversarial multi-flip: contradictory boundaries with interior oscillation
        (1..=17).map(|i| i == 1 || i == 5 || i == 11).collect(),
        // Alternating parity (16 flips)
        (1..=17).map(|i| i % 2 == 0).collect(),
    ];
    for _ in 0..40 {
        let len = 17usize;
        let seq_bits: Vec<bool> = (0..len)
            .map(|_| {
                state ^= state << 13;
                state ^= state >> 7;
                state ^= state << 17;
                state.trailing_zeros() >= 2
            })
            .collect();
        patterns.push(seq_bits);
    }

    let declared_monotone = MonotonicityShape::GuaranteedMonotone {
        expected_direction: Some(TransitionDirection::UnsatisfiedToSatisfied),
    };

    for values in &patterns {
        let n = values.len() as u64;
        let (history, predicate) = ref_history(values);
        let head = dummy_head_body(test_repo_id(), n);
        let context = BisectionContext {
            head_id: fake_head_id(n as u8),
            head_body: &head,
            available_capsules: &[],
            historical_batches: &history,
            base_refs: &refs,
            disclosure_policy: None,
            snapshot_limits: SnapshotLimits::default(),
        };
        let r = range(1, n);
        let (oracle_first, _) = linear_scan_oracle(r, &predicate, &context).unwrap();

        // Exhaustive modes (LinearOnly & BoundedSegmented) ALWAYS agree with the full linear oracle,
        // regardless of flip count (zero, one, or many).
        let linear = execute_bisection(
            r,
            MonotonicityShape::LinearOnly {
                max_steps: values.len(),
            },
            &predicate,
            &context,
        );
        let segmented = execute_bisection(
            r,
            MonotonicityShape::BoundedSegmented {
                segment_size: 4,
                max_steps: values.len(),
            },
            &predicate,
            &context,
        );
        assert_eq!(linear.transition_found, oracle_first);
        assert_eq!(segmented.transition_found, oracle_first);

        let flips = values.windows(2).filter(|w| w[0] != w[1]).count();
        if flips >= 2 {
            saw_multi_flip_exhaustive_exact += 1;
        }

        // Declared GuaranteedMonotone over the same history:
        let mono = execute_bisection(r, declared_monotone, &predicate, &context);
        assert!(mono.steps_taken <= logarithmic_probe_budget(n));
        assert_ne!(
            mono.receipt_digest, linear.receipt_digest,
            "monotone assumption receipt must remain cryptographically distinct from exhaustive receipt"
        );
        if values[0] && !values[values.len() - 1] {
            // Boundary contradiction MUST refuse NonMonotoneDetected.
            assert!(matches!(
                mono.termination,
                BisectionTermination::Refused {
                    reason: BisectionRefusal::NonMonotoneDetected { sequence: 1, .. }
                }
            ));
            assert_eq!(mono.transition_found, None);
            saw_boundary_refusal += 1;
        } else if flips <= 1 {
            // Truly monotone data (0 or 1 U->S flip) MUST agree identically with linear_scan_oracle.
            assert_eq!(mono.transition_found, oracle_first);
        } else if mono.transition_found != oracle_first {
            // Interior non-monotone violation with compatible boundaries: conditional result
            // may diverge from exhaustive first match, and receipt binds GuaranteedMonotone.
            assert_eq!(mono.monotonicity_shape, declared_monotone);
            saw_interior_divergence += 1;
        }
    }

    assert!(saw_multi_flip_exhaustive_exact >= 20);
    assert!(saw_boundary_refusal >= 1);
    assert!(saw_interior_divergence >= 1);
}

#[test]
fn receipt_is_byte_identical_across_batch_input_order_and_concurrent_threads() {
    use std::sync::{Arc, Barrier};

    let values: Vec<bool> = (1..=64).map(|pos| pos >= 39).collect();
    let (ordered_history, predicate) = ref_history(&values);
    let mut reversed_history = ordered_history.clone();
    reversed_history.reverse();
    let mut interleaved_history = Vec::with_capacity(ordered_history.len());
    for (left, right) in ordered_history
        .iter()
        .take(32)
        .zip(ordered_history.iter().skip(32).rev())
    {
        interleaved_history.push(right.clone());
        interleaved_history.push(left.clone());
    }

    let head = dummy_head_body(test_repo_id(), 64);
    let refs = BTreeMap::new();
    let shape = MonotonicityShape::GuaranteedMonotone {
        expected_direction: Some(TransitionDirection::UnsatisfiedToSatisfied),
    };
    let r = range(1, 64);

    let baseline = execute_bisection(
        r,
        shape,
        &predicate,
        &BisectionContext {
            head_id: fake_head_id(64),
            head_body: &head,
            available_capsules: &[],
            historical_batches: &ordered_history,
            base_refs: &refs,
            disclosure_policy: None,
            snapshot_limits: SnapshotLimits::default(),
        },
    );
    assert_eq!(baseline.transition_found, Some(seq(39)));

    // Different input slice orderings must yield byte-identical receipt digest and probe list.
    for variant in [&reversed_history, &interleaved_history] {
        let receipt = execute_bisection(
            r,
            shape,
            &predicate,
            &BisectionContext {
                head_id: fake_head_id(64),
                head_body: &head,
                available_capsules: &[],
                historical_batches: variant,
                base_refs: &refs,
                disclosure_policy: None,
                snapshot_limits: SnapshotLimits::default(),
            },
        );
        assert_eq!(receipt.receipt_digest, baseline.receipt_digest);
        assert_eq!(receipt.probes, baseline.probes);
        assert_eq!(receipt.termination, baseline.termination);
    }

    // Concurrent multi-threaded execution must produce byte-identical receipts across schedules.
    let shared_history = Arc::new(reversed_history);
    let shared_head = Arc::new(head);
    let shared_refs = Arc::new(refs);
    let shared_pred = Arc::new(predicate);
    let barrier = Arc::new(Barrier::new(8));
    let handles: Vec<_> = (0..8)
        .map(|_| {
            let h = Arc::clone(&shared_history);
            let hd = Arc::clone(&shared_head);
            let rf = Arc::clone(&shared_refs);
            let pr = Arc::clone(&shared_pred);
            let br = Arc::clone(&barrier);
            std::thread::spawn(move || {
                br.wait();
                execute_bisection(
                    r,
                    shape,
                    pr.as_ref(),
                    &BisectionContext {
                        head_id: fake_head_id(64),
                        head_body: hd.as_ref(),
                        available_capsules: &[],
                        historical_batches: h.as_ref(),
                        base_refs: rf.as_ref(),
                        disclosure_policy: None,
                        snapshot_limits: SnapshotLimits::default(),
                    },
                )
            })
        })
        .collect();
    for handle in handles {
        let receipt = handle.join().expect("thread completes");
        assert_eq!(receipt.receipt_digest, baseline.receipt_digest);
        assert_eq!(receipt.probes, baseline.probes);
        assert_eq!(receipt.termination, baseline.termination);
    }
}
