//! Historical selection must spend its bounded search on nearby branches,
//! without granting a caller-supplied object ID independent read authority.

use super::*;

struct MergedHistory {
    source: Source,
    base: GitOid,
    selected: GitOid,
    long_tip: GitOid,
    bridge: GitOid,
    direct_tip: GitOid,
    two_hop_tip: GitOid,
    before: GitOid,
    after: GitOid,
}

impl MergedHistory {
    fn new(format: GitHashAlgorithm, older_commits: usize) -> Self {
        let mut source = Source::new(format);
        let old = source.file(b"file", b"before\n", 0o100644);
        let new = source.file(b"file", b"after\n", 0o100644);
        let keep = source.file(b"keep", b"target-only\0\xff", 0o100755);
        let old_tree = source.store_tree(vec![old.clone()]);
        let new_tree = source.store_tree(vec![new.clone()]);
        let base = source.store_commit(old_tree, &[], "base");
        let selected = source.store_commit(new_tree, &[base], "selected change");
        let mut long_tip = base;
        for index in 0..older_commits {
            long_tip = source.store_commit(old_tree, &[long_tip], &format!("older {index}"));
        }
        let direct_tip = source.store_commit(new_tree, &[long_tip, selected], "direct merge");
        let bridge = source.store_commit(new_tree, &[selected], "later source commit");
        let two_hop_tip = source.store_commit(new_tree, &[long_tip, bridge], "two-hop merge");
        let before_tree = source.store_tree(vec![old, keep.clone()]);
        let after_tree = source.store_tree(vec![new, keep]);
        let before = source.store_commit(before_tree, &[base], "target before");
        let after = source.store_commit(after_tree, &[selected], "target after");
        Self {
            source,
            base,
            selected,
            long_tip,
            bridge,
            direct_tip,
            two_hop_tip,
            before,
            after,
        }
    }

    fn request(&self, tip: GitOid, direction: ReplayDirection) -> ReplayRequest {
        let target = match direction {
            ReplayDirection::CherryPick => self.before,
            ReplayDirection::Revert => self.after,
        };
        request(target, tip, self.selected, direction)
    }
}

#[test]
fn nearby_selected_changes_replay_above_long_unrelated_first_parent_history() {
    for format in [GitHashAlgorithm::Sha1, GitHashAlgorithm::Sha256] {
        let fixture = MergedHistory::new(format, PreparationLimits::default().max_commits + 1);
        for direction in [ReplayDirection::CherryPick, ReplayDirection::Revert] {
            let direct = clean(
                &fixture.source,
                fixture.request(fixture.selected, direction),
            );
            let expected_tree = fixture.source.commits[&match direction {
                ReplayDirection::CherryPick => fixture.after,
                ReplayDirection::Revert => fixture.before,
            }]
                .tree;
            for tip in [fixture.direct_tip, fixture.two_hop_tip] {
                let inputs = fixture.request(tip, direction);
                fixture.source.read_commits.borrow_mut().clear();
                let prepared = clean(&fixture.source, inputs);
                assert_eq!(prepared.tree, expected_tree);
                assert_eq!(prepared.commit, direct.commit);
                assert_eq!(prepared.objects, direct.objects);
                assert_eq!(prepared.coordinates.request, inputs);
                let mut expected_reads = vec![tip];
                if tip == fixture.two_hop_tip {
                    expected_reads.extend([fixture.long_tip, fixture.bridge]);
                }
                expected_reads.extend([fixture.selected, fixture.base, inputs.target]);
                assert_eq!(*fixture.source.read_commits.borrow(), expected_reads);
                assert_eq!(prepared, clean(&fixture.source, inputs));
            }
        }
    }
}

#[test]
fn nearby_replay_keeps_exact_commit_edge_and_discovery_limits() {
    for format in [GitHashAlgorithm::Sha1, GitHashAlgorithm::Sha256] {
        let fixture = MergedHistory::new(format, 8);
        for direction in [ReplayDirection::CherryPick, ReplayDirection::Revert] {
            for (tip, commits, edges) in [(fixture.direct_tip, 4, 4), (fixture.two_hop_tip, 6, 6)] {
                let inputs = fixture.request(tip, direction);
                let limits = PreparationLimits {
                    max_commits: commits,
                    max_edges: edges,
                    ..PreparationLimits::default()
                };
                assert!(matches!(
                    prepare_replay(&fixture.source, format, inputs, &metadata(), limits),
                    Ok(ReplayPreparation::Clean(_))
                ));
                assert!(matches!(
                    prepare_replay(
                        &fixture.source,
                        format,
                        inputs,
                        &metadata(),
                        PreparationLimits {
                            max_commits: commits - 1,
                            ..limits
                        },
                    ),
                    Err(ReplayError::Preparation(PreparationError::Budget(
                        "history commits"
                    )))
                ));
                assert!(matches!(
                    prepare_replay(
                        &fixture.source,
                        format,
                        inputs,
                        &metadata(),
                        PreparationLimits {
                            max_edges: edges - 1,
                            ..limits
                        },
                    ),
                    Err(ReplayError::Preparation(PreparationError::Budget(
                        "history edges"
                    )))
                ));
            }
            // A reachable selected edge cannot bypass the unique-discovery
            // ceiling merely because some queued bodies have not been read.
            fixture.source.read_commits.borrow_mut().clear();
            assert!(matches!(
                prepare_replay(
                    &fixture.source,
                    format,
                    fixture.request(fixture.two_hop_tip, direction),
                    &metadata(),
                    PreparationLimits {
                        max_commits: 4,
                        ..PreparationLimits::default()
                    },
                ),
                Err(ReplayError::Preparation(PreparationError::Budget(
                    "history frontier"
                )))
            ));
            assert!(
                !fixture
                    .source
                    .read_commits
                    .borrow()
                    .contains(&fixture.selected)
            );
        }
    }
}

#[test]
fn parent_lookahead_never_reads_an_unproven_caller_selected_commit() {
    for format in [GitHashAlgorithm::Sha1, GitHashAlgorithm::Sha256] {
        let fixture = MergedHistory::new(format, 8);
        for direction in [ReplayDirection::CherryPick, ReplayDirection::Revert] {
            fixture.source.read_commits.borrow_mut().clear();
            // The independent target exists in this source, but is not an
            // ancestor of its visible merge tip. It grants no alternate path.
            let inputs = request(
                fixture.before,
                fixture.two_hop_tip,
                fixture.before,
                direction,
            );
            assert!(matches!(
                prepare_replay(
                    &fixture.source,
                    format,
                    inputs,
                    &metadata(),
                    PreparationLimits::default()
                ),
                Err(ReplayError::CommitOutsideSourceHistory)
            ));
            let reads = fixture.source.read_commits.borrow();
            assert!(!reads.contains(&fixture.before));
            assert!(!reads.contains(&fixture.after));
            assert_eq!(reads.len(), reads.iter().collect::<BTreeSet<_>>().len());
        }
    }
}

#[test]
fn selected_parent_lookahead_checks_the_whole_header_and_its_edge_budget() {
    for format in [GitHashAlgorithm::Sha1, GitHashAlgorithm::Sha256] {
        for direction in [ReplayDirection::CherryPick, ReplayDirection::Revert] {
            let mut fixture = MergedHistory::new(format, 8);
            let inputs = fixture.request(fixture.direct_tip, direction);
            // A bad later parent must not be hidden by finding the selected
            // identity earlier in the same otherwise-valid header.
            fixture
                .source
                .commits
                .get_mut(&fixture.direct_tip)
                .unwrap()
                .parents
                .push(fixture.direct_tip);
            assert!(matches!(
                prepare_replay(&fixture.source, format, inputs, &metadata(), PreparationLimits::default()),
                Err(ReplayError::Preparation(PreparationError::Source(MergeSourceError::InvalidObject(id))))
                    if id == fixture.direct_tip
            ));
            assert_eq!(
                *fixture.source.read_commits.borrow(),
                vec![fixture.direct_tip]
            );
            fixture
                .source
                .commits
                .get_mut(&fixture.direct_tip)
                .unwrap()
                .parents
                .pop();
            fixture.source.read_commits.borrow_mut().clear();
            assert!(matches!(
                prepare_replay(
                    &fixture.source,
                    format,
                    inputs,
                    &metadata(),
                    PreparationLimits {
                        max_edges: 1,
                        ..PreparationLimits::default()
                    },
                ),
                Err(ReplayError::Preparation(PreparationError::Budget(
                    "history edges"
                )))
            ));
            assert_eq!(
                *fixture.source.read_commits.borrow(),
                vec![fixture.direct_tip]
            );
            assert!(matches!(
                prepare_replay(
                    &fixture.source,
                    format,
                    inputs,
                    &metadata(),
                    PreparationLimits::default()
                ),
                Ok(ReplayPreparation::Clean(_))
            ));
        }
    }
}

#[test]
fn selected_parent_lookahead_retains_missing_and_malformed_object_errors() {
    for format in [GitHashAlgorithm::Sha1, GitHashAlgorithm::Sha256] {
        for direction in [ReplayDirection::CherryPick, ReplayDirection::Revert] {
            let mut fixture = MergedHistory::new(format, 8);
            let inputs = fixture.request(fixture.direct_tip, direction);
            let original = fixture.source.commits.remove(&fixture.selected).unwrap();
            assert!(matches!(
                prepare_replay(&fixture.source, format, inputs, &metadata(), PreparationLimits::default()),
                Err(ReplayError::Preparation(PreparationError::Source(MergeSourceError::Unavailable(id))))
                    if id == fixture.selected
            ));
            assert_eq!(
                *fixture.source.read_commits.borrow(),
                vec![fixture.direct_tip, fixture.selected]
            );
            fixture.source.commits.insert(
                fixture.selected,
                CommitInput {
                    tree: original.tree,
                    parents: vec![fixture.selected],
                },
            );
            fixture.source.read_commits.borrow_mut().clear();
            assert!(matches!(
                prepare_replay(&fixture.source, format, inputs, &metadata(), PreparationLimits::default()),
                Err(ReplayError::Preparation(PreparationError::Source(MergeSourceError::InvalidObject(id))))
                    if id == fixture.selected
            ));
            assert_eq!(
                *fixture.source.read_commits.borrow(),
                vec![fixture.direct_tip, fixture.selected]
            );
            fixture.source.commits.insert(fixture.selected, original);
            assert!(matches!(
                prepare_replay(
                    &fixture.source,
                    format,
                    inputs,
                    &metadata(),
                    PreparationLimits::default()
                ),
                Ok(ReplayPreparation::Clean(_))
            ));
        }
    }
}

struct CancelDuringParentScan<'a> {
    source: &'a Source,
    tip: GitOid,
    probes_after_tip_read: Cell<usize>,
}

impl MergeObjectSource for CancelDuringParentScan<'_> {
    fn checkpoint(&self) -> Result<(), MergeSourceError> {
        self.source.checkpoint()?;
        if self.source.read_commits.borrow().first() == Some(&self.tip) {
            let probes = self.probes_after_tip_read.get() + 1;
            self.probes_after_tip_read.set(probes);
            if probes >= 3 {
                return Err(MergeSourceError::Cancelled);
            }
        }
        Ok(())
    }
    fn commit(&self, id: GitOid) -> Result<CommitInput, MergeSourceError> {
        self.source.commit(id)
    }
    fn tree(&self, id: GitOid) -> Result<Vec<MergeEntry>, MergeSourceError> {
        self.source.tree(id)
    }
    fn blob(&self, id: GitOid) -> Result<Vec<u8>, MergeSourceError> {
        self.source.blob(id)
    }
}

#[test]
fn selected_parent_lookahead_observes_cancellation_before_reading_that_parent() {
    for format in [GitHashAlgorithm::Sha1, GitHashAlgorithm::Sha256] {
        for direction in [ReplayDirection::CherryPick, ReplayDirection::Revert] {
            let fixture = MergedHistory::new(format, 8);
            let source = CancelDuringParentScan {
                source: &fixture.source,
                tip: fixture.direct_tip,
                probes_after_tip_read: Cell::new(0),
            };
            let inputs = fixture.request(fixture.direct_tip, direction);
            assert!(matches!(
                prepare_replay(
                    &source,
                    format,
                    inputs,
                    &metadata(),
                    PreparationLimits::default()
                ),
                Err(ReplayError::Preparation(PreparationError::Source(
                    MergeSourceError::Cancelled
                )))
            ));
            assert_eq!(source.probes_after_tip_read.get(), 3);
            assert_eq!(
                *fixture.source.read_commits.borrow(),
                vec![fixture.direct_tip]
            );
            assert!(matches!(
                prepare_replay(
                    &fixture.source,
                    format,
                    inputs,
                    &metadata(),
                    PreparationLimits::default()
                ),
                Ok(ReplayPreparation::Clean(_))
            ));
        }
    }
}
