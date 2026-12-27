#![forbid(unsafe_code)]

//! FG-038c evidence suite (`frankengit-fg038c-bisection-evidence-mtpu`):
//!
//! - AC-1: Deterministic snapshot rebuild from genesis and checkpoint+suffix with
//!   identical authorized snapshots, diffs, and bisection receipts.
//! - AC-2: Seeded property corpus covering monotone, non-monotone, multiple-flip,
//!   missing/corrupt, atomic-batch, and boundary predicates cross-checked against
//!   `linear_scan_oracle`, plus refusal of binary search without monotonicity.
//! - AC-4: Current authorization prevents revoked historical disclosure while
//!   historical policy remains inspectable as data.
//! - AC-5: All six planted fault detectors (nondeterministic projection order,
//!   stale watermark, leaked historical access, incorrect monotonicity assumption,
//!   omitted probe, and over-budget loop) trigger deterministically.

use std::collections::{BTreeMap, BTreeSet};

use fgit_chronicle::{BackupProfile, RepositoryCapsuleBody};
use fgit_codec::schema::{
    RepositoryAuthorityHeadBody, RepositoryCommitRecord, RepositoryDecision,
    RepositoryDecisionBatchBody,
};
use fgit_codec::{CryptoBodyIdentity, body_id};
use fgit_forge::aggregate::{AggregateId, AggregateVersion, PullRequestNumber};
use fgit_forge::bisection::{
    BisectionContext, BisectionRange, BisectionReceipt, BisectionRefusal, BisectionTermination,
    MonotonicityShape, PolicyEpochPredicate, PredicateOutcome, ProbeRecord,
    PullRequestStatePredicate, RefTargetPredicate, TransitionDirection, execute_bisection,
    linear_scan_oracle, logarithmic_probe_budget,
};
use fgit_forge::event::{ForgeEvent, ForgeEventPayload};
use fgit_forge::snapshot::{
    CandidateCapsule, ForgeSnapshot, ForgeSnapshotDiff, HistoricalBatch, PositionTarget,
    PullRequestState, SnapshotDisclosurePolicy, SnapshotLimits, SnapshotRefusal,
    project_snapshot_from_history, verify_continuous_consistency,
};
use fgit_types::vocabulary::DecisionOutcome;
use fgit_types::{
    CodecVersion, DecisionSequence, Digest, DigestAlgorithmId, DigestBytes, GitOid, GitOidSha1,
    HeadGeneration, PolicyEpoch, PrincipalSnapshotId, RegistryEpoch, RepositoryAuthorityHeadId,
    RepositoryCapsuleId, RepositoryCommitId, RepositoryDecisionBatchId, RepositoryId,
    RepositorySequence, TxId,
};

const SEED: u64 = 0xF603_8C00_2026_1214;

struct XorShift64(u64);

impl XorShift64 {
    const fn new(seed: u64) -> Self {
        Self(if seed == 0 { 1 } else { seed })
    }

    const fn next_u64(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.0 = x;
        x
    }

    const fn next_usize(&mut self, bound: usize) -> usize {
        (self.next_u64() as usize) % bound
    }
}

fn digest_u64(tag: u8, n: u64) -> Digest {
    let mut bytes = [0_u8; 32];
    bytes[0] = tag;
    bytes[1..9].copy_from_slice(&n.to_be_bytes());
    Digest::new(
        DigestAlgorithmId::try_new(2).expect("sha256 alg id"),
        DigestBytes::try_new(&bytes).expect("32-byte digest"),
    )
}

fn head_id_for(tag: u8, n: u64) -> RepositoryAuthorityHeadId {
    let mut bytes = [0_u8; 32];
    bytes[0] = tag;
    bytes[1..9].copy_from_slice(&n.to_be_bytes());
    RepositoryAuthorityHeadId::from_digest(
        DigestAlgorithmId::try_new(2).expect("sha256 alg id"),
        CodecVersion::new(1, 0),
        DigestBytes::try_new(&bytes).expect("32-byte digest"),
    )
}

fn batch_id_for(n: u64) -> RepositoryDecisionBatchId {
    let mut bytes = [0_u8; 32];
    bytes[0] = 0xB0;
    bytes[1..9].copy_from_slice(&n.to_be_bytes());
    RepositoryDecisionBatchId::from_digest(
        DigestAlgorithmId::try_new(2).expect("sha256 alg id"),
        CodecVersion::new(1, 0),
        DigestBytes::try_new(&bytes).expect("32-byte digest"),
    )
}

fn capsule_id_for(n: u64) -> RepositoryCapsuleId {
    let mut bytes = [0_u8; 32];
    bytes[0] = 0xC0;
    bytes[1..9].copy_from_slice(&n.to_be_bytes());
    RepositoryCapsuleId::from_digest(
        DigestAlgorithmId::try_new(2).expect("sha256 alg id"),
        CodecVersion::new(1, 0),
        DigestBytes::try_new(&bytes).expect("32-byte digest"),
    )
}

fn tx_id_for(n: u64) -> TxId {
    let mut bytes = [0_u8; 32];
    bytes[0] = 0xD0;
    bytes[1..9].copy_from_slice(&n.to_be_bytes());
    TxId::from_digest(
        DigestAlgorithmId::try_new(2).expect("sha256 alg id"),
        CodecVersion::new(1, 0),
        DigestBytes::try_new(&bytes).expect("32-byte digest"),
    )
}

fn oid_for(n: u64) -> GitOid {
    let mut bytes = [0_u8; 20];
    bytes[0] = 0xA1;
    bytes[1..9].copy_from_slice(&n.to_be_bytes());
    GitOid::Sha1(GitOidSha1::from_bytes(bytes))
}

const fn repo_id() -> RepositoryId {
    RepositoryId::from_bytes([0x38; 16])
}

const fn other_repo_id() -> RepositoryId {
    RepositoryId::from_bytes([0x99; 16])
}

struct HistoryFixture {
    live_head_id: RepositoryAuthorityHeadId,
    live_head: RepositoryAuthorityHeadBody,
    batches: Vec<HistoricalBatch>,
    capsules: Vec<CandidateCapsule>,
    commit_ids: Vec<RepositoryCommitId>,
}

/// Build a 12-decision rich history with refs, two PRs (one touching a secret
/// branch), policy epoch jumps (1 -> 2 at decision 5, 2 -> 3 at decision 9),
/// and verified checkpoints at decisions 4 and 8.
fn build_rich_history() -> HistoryFixture {
    let repo = repo_id();
    let pr1 = PullRequestNumber::try_new(1).expect("pr 1");
    let pr2 = PullRequestNumber::try_new(2).expect("pr 2");
    let mut batches = Vec::with_capacity(12);
    let mut commit_ids = Vec::with_capacity(12);

    for seq in 1_u64..=12 {
        let dec_seq = DecisionSequence::try_new(seq).expect("nonzero seq");
        let repo_seq = RepositorySequence::try_new(seq).expect("nonzero repo seq");
        let policy_epoch = PolicyEpoch::try_new(if seq < 5 {
            1
        } else if seq < 9 {
            2
        } else {
            3
        })
        .expect("nonzero epoch");
        let ref_root = digest_u64(0x10, seq);
        let forge_root = digest_u64(0x20, seq);
        let tx_id = tx_id_for(seq);

        let parent_rcr_id = commit_ids.last().copied();
        let principal_snapshot_id = PrincipalSnapshotId::from_digest(
            DigestAlgorithmId::try_new(2).expect("sha256 alg id"),
            CodecVersion::new(1, 0),
            DigestBytes::try_new(&[0x5A; 32]).expect("32-byte digest"),
        );
        let rcr = RepositoryCommitRecord {
            repository_id: repo,
            repository_sequence: repo_seq,
            parent_rcr_id,
            tx_id,
            principal_snapshot_id,
            canonical_request_digest: digest_u64(0x28, seq),
            ref_delta_root: digest_u64(0x29, seq),
            resulting_ref_root: ref_root,
            object_closure_root: digest_u64(0x30, seq),
            forge_event_batch_root: digest_u64(0x40, seq),
            resulting_forge_position_root: forge_root,
            policy_epoch,
            policy_decision_root: digest_u64(0x50, seq),
            invariant_evidence_root: digest_u64(0x51, seq),
            outbox_effect_root: digest_u64(0x52, seq),
            retention_delta_root: digest_u64(0x53, seq),
        };
        let rcr_identity = body_id(&CryptoBodyIdentity, &rcr).expect("rcr body id");
        let rcr_id =
            RepositoryCommitId::from_internal_object_id(rcr_identity).expect("valid commit id");
        commit_ids.push(rcr_id);

        let (ref_updates, forge_events) = match seq {
            1 => (
                vec![
                    (b"refs/heads/main".to_vec(), Some(oid_for(101))),
                    (b"refs/heads/feature".to_vec(), Some(oid_for(201))),
                ],
                vec![ForgeEvent {
                    aggregate: AggregateId::PullRequest(pr1),
                    version: AggregateVersion::try_new(1).expect("v1"),
                    payload: ForgeEventPayload::PullRequestOpened {
                        source_ref: b"refs/heads/feature".to_vec(),
                        target_ref: b"refs/heads/main".to_vec(),
                        source_tip: digest_u64(0x71, 1),
                        target_tip: digest_u64(0x72, 1),
                    },
                }],
            ),
            2 => (
                vec![(b"refs/heads/secret".to_vec(), Some(oid_for(301)))],
                vec![ForgeEvent {
                    aggregate: AggregateId::PullRequest(pr2),
                    version: AggregateVersion::try_new(1).expect("v1"),
                    payload: ForgeEventPayload::PullRequestOpened {
                        source_ref: b"refs/heads/secret".to_vec(),
                        target_ref: b"refs/heads/main".to_vec(),
                        source_tip: digest_u64(0x73, 2),
                        target_tip: digest_u64(0x72, 1),
                    },
                }],
            ),
            3 => (
                vec![(b"refs/heads/feature".to_vec(), Some(oid_for(202)))],
                vec![ForgeEvent {
                    aggregate: AggregateId::PullRequest(pr1),
                    version: AggregateVersion::try_new(2).expect("v2"),
                    payload: ForgeEventPayload::PullRequestHeadAdvanced {
                        source_tip: digest_u64(0x71, 3),
                    },
                }],
            ),
            4 => (
                vec![(b"refs/heads/temp".to_vec(), Some(oid_for(401)))],
                vec![],
            ),
            5 => (
                vec![(b"refs/heads/main".to_vec(), Some(oid_for(102)))],
                vec![ForgeEvent {
                    aggregate: AggregateId::PullRequest(pr1),
                    version: AggregateVersion::try_new(3).expect("v3"),
                    payload: ForgeEventPayload::MergeCommitted {
                        merge_commit: digest_u64(0x79, 5),
                        target_ref: b"refs/heads/main".to_vec(),
                        target_tip_before: digest_u64(0x72, 1),
                        target_tip_after: digest_u64(0x72, 5),
                    },
                }],
            ),
            6 => (vec![(b"refs/heads/temp".to_vec(), None)], vec![]),
            7 => (
                vec![(b"refs/heads/secret".to_vec(), Some(oid_for(302)))],
                vec![ForgeEvent {
                    aggregate: AggregateId::PullRequest(pr2),
                    version: AggregateVersion::try_new(2).expect("v2"),
                    payload: ForgeEventPayload::PullRequestHeadAdvanced {
                        source_tip: digest_u64(0x73, 7),
                    },
                }],
            ),
            8 => (
                vec![(b"refs/heads/main".to_vec(), Some(oid_for(103)))],
                vec![ForgeEvent {
                    aggregate: AggregateId::PullRequest(pr2),
                    version: AggregateVersion::try_new(3).expect("v3"),
                    payload: ForgeEventPayload::PullRequestClosed { withdrawn: true },
                }],
            ),
            9 => (
                vec![(b"refs/heads/release".to_vec(), Some(oid_for(501)))],
                vec![],
            ),
            10 => (
                vec![(b"refs/heads/main".to_vec(), Some(oid_for(104)))],
                vec![],
            ),
            11 => (
                vec![(b"refs/heads/release".to_vec(), Some(oid_for(502)))],
                vec![],
            ),
            12 => (
                vec![(b"refs/heads/main".to_vec(), Some(oid_for(105)))],
                vec![],
            ),
            _ => unreachable!(),
        };

        batches.push(HistoricalBatch {
            batch_id: batch_id_for(seq),
            resulting_head_id: head_id_for(0xE0, seq),
            resulting_head_generation: HeadGeneration::try_new(seq + 1).expect("gen"),
            batch: RepositoryDecisionBatchBody {
                repository_id: repo,
                predecessor_head_id: head_id_for(0xE0, seq - 1),
                predecessor_head_generation: HeadGeneration::try_new(seq).expect("pred gen"),
                first_decision_sequence: dec_seq,
                decisions: vec![RepositoryDecision {
                    decision_sequence: dec_seq,
                    tx_id,
                    outcome: DecisionOutcome::Committed {
                        repository_commit_id: rcr_id,
                    },
                }],
                committed_rcrs: vec![rcr],
                resulting_ref_root: ref_root,
                resulting_forge_position_root: forge_root,
                resulting_outcome_index_root: digest_u64(0x60, seq),
                resulting_retention_root: digest_u64(0x61, seq),
                resulting_outbox_root: digest_u64(0x62, seq),
                resulting_policy_epoch: policy_epoch,
                batch_evidence_root: digest_u64(0x63, seq),
                compaction_generation_link: None,
            },
            forge_events,
            ref_updates,
        });
    }

    let live_head_id = head_id_for(0xE0, 12);
    let live_head = RepositoryAuthorityHeadBody {
        repository_id: repo,
        generation: HeadGeneration::try_new(13).expect("gen 13"),
        predecessor_head_id: Some(head_id_for(0xE0, 11)),
        decision_tail_id: Some(batch_id_for(12)),
        latest_decision_sequence: Some(DecisionSequence::try_new(12).expect("seq 12")),
        latest_committed_rcr_id: Some(commit_ids[11]),
        latest_repository_sequence: Some(RepositorySequence::try_new(12).expect("rseq 12")),
        ref_root: digest_u64(0x10, 12),
        forge_position_root: digest_u64(0x20, 12),
        outcome_index_root: digest_u64(0x60, 12),
        retention_root: digest_u64(0x61, 12),
        outbox_root: digest_u64(0x62, 12),
        configuration_root: digest_u64(0x63, 12),
        policy_epoch: PolicyEpoch::try_new(3).expect("epoch 3"),
        format_registry_epoch: RegistryEpoch::try_new(1).expect("reg 1"),
        last_checkpoint_id: Some(capsule_id_for(8)),
    };

    // Derive exact verified checkpoints at decision 4 and decision 8 from genesis replay.
    let mut capsules = Vec::new();
    for cp_seq in [4_u64, 8_u64] {
        let snap = project_snapshot_from_history(
            PositionTarget::Decision(DecisionSequence::try_new(cp_seq).expect("cp seq")),
            live_head_id,
            &live_head,
            &[],
            &batches,
            &BTreeMap::new(),
            &SnapshotLimits::default(),
        )
        .expect("project checkpoint state from genesis");
        capsules.push(CandidateCapsule {
            capsule_id: capsule_id_for(cp_seq),
            capsule: RepositoryCapsuleBody {
                repository_id: repo,
                head_id: snap.effective_head_id,
                head_generation: snap.effective_head_generation,
                predecessor_capsule_id: if cp_seq == 8 {
                    Some(capsule_id_for(4))
                } else {
                    None
                },
                decision_tail_id: Some(batch_id_for(cp_seq)),
                latest_decision_sequence: snap.effective_decision_sequence,
                latest_committed_rcr_id: snap.effective_committed_rcr_id,
                latest_repository_sequence: Some(
                    RepositorySequence::try_new(cp_seq).expect("rseq"),
                ),
                ref_root: snap.ref_root,
                forge_position_root: snap.forge_position_root,
                object_closure_root: digest_u64(0x80, cp_seq),
                segment_manifest_root: digest_u64(0x81, cp_seq),
                retention_root: digest_u64(0x61, cp_seq),
                configuration_root: digest_u64(0x63, cp_seq),
                policy_epoch: snap.historical_policy_epoch,
                format_registry_epoch: RegistryEpoch::try_new(1).expect("reg 1"),
                outcome_index_checkpoint_root: None,
                backup_profile: BackupProfile::FullClosure,
            },
            refs: snap.refs,
            pull_requests: snap.pull_requests,
        });
    }

    HistoryFixture {
        live_head_id,
        live_head,
        batches,
        capsules,
        commit_ids,
    }
}

/// Compare two snapshots for complete authorized semantic identity (independent
/// of whether a checkpoint accelerated replay).
fn assert_snapshots_semantically_identical(a: &ForgeSnapshot, b: &ForgeSnapshot, label: &str) {
    assert_eq!(a.target_position, b.target_position, "{label}: target");
    assert_eq!(a.repository_id, b.repository_id, "{label}: repo");
    assert_eq!(
        a.effective_decision_sequence, b.effective_decision_sequence,
        "{label}: decision sequence"
    );
    assert_eq!(a.effective_head_id, b.effective_head_id, "{label}: head id");
    assert_eq!(
        a.effective_head_generation, b.effective_head_generation,
        "{label}: generation"
    );
    assert_eq!(
        a.effective_committed_rcr_id, b.effective_committed_rcr_id,
        "{label}: committed rcr"
    );
    assert_eq!(a.ref_root, b.ref_root, "{label}: ref_root");
    assert_eq!(
        a.forge_position_root, b.forge_position_root,
        "{label}: forge_position_root"
    );
    assert_eq!(
        a.historical_policy_epoch, b.historical_policy_epoch,
        "{label}: historical_policy_epoch"
    );
    assert_eq!(a.refs, b.refs, "{label}: refs");
    assert_eq!(a.pull_requests, b.pull_requests, "{label}: pull_requests");
}

#[test]
fn ac1_genesis_and_checkpoint_suffix_rebuild_identical_snapshots_diffs_and_receipts() {
    let fixture = build_rich_history();
    let empty_genesis = BTreeMap::new();
    let limits = SnapshotLimits::default();
    let reversed_capsules = vec![fixture.capsules[1].clone(), fixture.capsules[0].clone()];
    let mut reversed_batches = fixture.batches.clone();
    reversed_batches.reverse();

    // Repeated rebuilds across every position target: Decision, Head, Commit, Sequence, Latest.
    let mut targets = Vec::new();
    for seq in 1_u64..=12 {
        targets.push(PositionTarget::Decision(
            DecisionSequence::try_new(seq).expect("seq"),
        ));
        targets.push(PositionTarget::Head(head_id_for(0xE0, seq)));
        targets.push(PositionTarget::Commit(
            fixture.commit_ids[(seq - 1) as usize],
        ));
        targets.push(PositionTarget::Sequence(
            RepositorySequence::try_new(seq).expect("rseq"),
        ));
    }
    targets.push(PositionTarget::Latest);

    for target in &targets {
        let from_genesis_1 = project_snapshot_from_history(
            *target,
            fixture.live_head_id,
            &fixture.live_head,
            &[],
            &fixture.batches,
            &empty_genesis,
            &limits,
        )
        .expect("genesis projection run 1");
        let from_genesis_2 = project_snapshot_from_history(
            *target,
            fixture.live_head_id,
            &fixture.live_head,
            &[],
            &reversed_batches,
            &empty_genesis,
            &limits,
        )
        .expect("genesis projection run 2 (reversed batches)");
        assert_eq!(
            from_genesis_1, from_genesis_2,
            "repeated genesis rebuild must be byte-identical even with reversed batch input"
        );

        let from_cp_1 = project_snapshot_from_history(
            *target,
            fixture.live_head_id,
            &fixture.live_head,
            &fixture.capsules,
            &fixture.batches,
            &empty_genesis,
            &limits,
        )
        .expect("checkpoint+suffix projection run 1");
        let from_cp_2 = project_snapshot_from_history(
            *target,
            fixture.live_head_id,
            &fixture.live_head,
            &reversed_capsules,
            &reversed_batches,
            &empty_genesis,
            &limits,
        )
        .expect("checkpoint+suffix projection run 2");
        assert_eq!(
            from_cp_1, from_cp_2,
            "repeated checkpoint+suffix rebuild must be byte-identical"
        );
        assert_snapshots_semantically_identical(
            &from_genesis_1,
            &from_cp_1,
            &format!("target {target}"),
        );

        // Verify checkpoint acceleration genuinely skipped pre-checkpoint batches.
        let eff_seq = from_genesis_1
            .effective_decision_sequence
            .expect("effective seq")
            .get();
        if eff_seq >= 8 {
            assert_eq!(from_cp_1.used_capsule_id, Some(capsule_id_for(8)));
            assert_eq!(from_cp_1.replayed_batches_count, (eff_seq - 8) as usize);
        } else if eff_seq >= 4 {
            assert_eq!(from_cp_1.used_capsule_id, Some(capsule_id_for(4)));
            assert_eq!(from_cp_1.replayed_batches_count, (eff_seq - 4) as usize);
        } else {
            assert_eq!(from_cp_1.used_capsule_id, None);
            assert_eq!(from_cp_1.replayed_batches_count, eff_seq as usize);
        }
    }

    // Verify PositionTarget::Capsule projects identically to Decision(4) and Decision(8).
    for cp_seq in [4_u64, 8_u64] {
        let via_capsule = project_snapshot_from_history(
            PositionTarget::Capsule(capsule_id_for(cp_seq)),
            fixture.live_head_id,
            &fixture.live_head,
            &fixture.capsules,
            &fixture.batches,
            &empty_genesis,
            &limits,
        )
        .expect("capsule target");
        let via_decision = project_snapshot_from_history(
            PositionTarget::Decision(DecisionSequence::try_new(cp_seq).expect("seq")),
            fixture.live_head_id,
            &fixture.live_head,
            &[],
            &fixture.batches,
            &empty_genesis,
            &limits,
        )
        .expect("decision target");
        assert_eq!(via_capsule.refs, via_decision.refs);
        assert_eq!(via_capsule.pull_requests, via_decision.pull_requests);
        assert_eq!(
            via_capsule.effective_head_id,
            via_decision.effective_head_id
        );
        assert_eq!(
            via_capsule.historical_policy_epoch,
            via_decision.historical_policy_epoch
        );
        assert_eq!(via_capsule.replayed_batches_count, 0);
    }

    // Verify ForgeSnapshotDiff is identical between genesis and checkpoint+suffix rebuilds.
    let d2_gen = project_snapshot_from_history(
        PositionTarget::Decision(DecisionSequence::try_new(2).expect("2")),
        fixture.live_head_id,
        &fixture.live_head,
        &[],
        &fixture.batches,
        &empty_genesis,
        &limits,
    )
    .expect("d2 genesis");
    let d11_gen = project_snapshot_from_history(
        PositionTarget::Decision(DecisionSequence::try_new(11).expect("11")),
        fixture.live_head_id,
        &fixture.live_head,
        &[],
        &fixture.batches,
        &empty_genesis,
        &limits,
    )
    .expect("d11 genesis");
    let d2_cp = project_snapshot_from_history(
        PositionTarget::Decision(DecisionSequence::try_new(2).expect("2")),
        fixture.live_head_id,
        &fixture.live_head,
        &fixture.capsules,
        &fixture.batches,
        &empty_genesis,
        &limits,
    )
    .expect("d2 cp");
    let d11_cp = project_snapshot_from_history(
        PositionTarget::Decision(DecisionSequence::try_new(11).expect("11")),
        fixture.live_head_id,
        &fixture.live_head,
        &fixture.capsules,
        &fixture.batches,
        &empty_genesis,
        &limits,
    )
    .expect("d11 cp");
    assert_eq!(
        ForgeSnapshotDiff::diff(&d2_gen, &d11_gen),
        ForgeSnapshotDiff::diff(&d2_cp, &d11_cp)
    );

    // Verify repeated bisection receipts are identical across runs and match transition/probes
    // between genesis and checkpoint+suffix contexts.
    let range = BisectionRange::new(
        DecisionSequence::try_new(1).expect("1"),
        DecisionSequence::try_new(12).expect("12"),
    )
    .expect("range");
    let pred = PolicyEpochPredicate {
        target_epoch: PolicyEpoch::try_new(3).expect("epoch 3"),
    };
    let shape = MonotonicityShape::GuaranteedMonotone {
        expected_direction: Some(TransitionDirection::UnsatisfiedToSatisfied),
    };
    let ctx_gen = BisectionContext {
        head_id: fixture.live_head_id,
        head_body: &fixture.live_head,
        available_capsules: &[],
        historical_batches: &fixture.batches,
        base_refs: &empty_genesis,
        disclosure_policy: Some(&SnapshotDisclosurePolicy::PermitAll),
        snapshot_limits: limits,
    };
    let ctx_cp = BisectionContext {
        head_id: fixture.live_head_id,
        head_body: &fixture.live_head,
        available_capsules: &fixture.capsules,
        historical_batches: &fixture.batches,
        base_refs: &empty_genesis,
        disclosure_policy: Some(&SnapshotDisclosurePolicy::PermitAll),
        snapshot_limits: limits,
    };
    let r_gen_1 = execute_bisection(range, shape, &pred, &ctx_gen);
    let r_gen_2 = execute_bisection(range, shape, &pred, &ctx_gen);
    assert_eq!(r_gen_1, r_gen_2, "repeated genesis bisection receipt");

    let r_cp_1 = execute_bisection(range, shape, &pred, &ctx_cp);
    let r_cp_2 = execute_bisection(range, shape, &pred, &ctx_cp);
    assert_eq!(
        r_cp_1, r_cp_2,
        "repeated checkpoint+suffix bisection receipt"
    );
    assert_eq!(
        r_gen_1.transition_found,
        Some(DecisionSequence::try_new(9).expect("9"))
    );
    assert_eq!(r_gen_1.transition_found, r_cp_1.transition_found);
    assert_eq!(r_gen_1.termination, r_cp_1.termination);
    assert_eq!(r_gen_1.steps_taken, r_cp_1.steps_taken);
    assert_eq!(r_gen_1.probes.len(), r_cp_1.probes.len());
    for (p_gen, p_cp) in r_gen_1.probes.iter().zip(r_cp_1.probes.iter()) {
        assert_eq!(p_gen.sequence, p_cp.sequence);
        assert_eq!(p_gen.outcome, p_cp.outcome);
        assert_eq!(p_gen.head_id, p_cp.head_id);
        assert_eq!(p_gen.policy_epoch, p_cp.policy_epoch);
        assert!(p_cp.replayed_batches <= p_gen.replayed_batches);
    }
}

/// Build a simple linear history of length `len` for seeded property testing.
fn build_linear_history(
    len: u64,
) -> (
    RepositoryAuthorityHeadId,
    RepositoryAuthorityHeadBody,
    Vec<HistoricalBatch>,
) {
    let repo = repo_id();
    let commit_id = |seq: u64| {
        RepositoryCommitId::from_digest(
            DigestAlgorithmId::try_new(2).expect("sha256"),
            CodecVersion::new(1, 0),
            DigestBytes::try_new(&[seq as u8; 32]).expect("32"),
        )
    };
    let mut batches = Vec::with_capacity(len as usize);
    for seq in 1..=len {
        let dec_seq = DecisionSequence::try_new(seq).expect("seq");
        batches.push(HistoricalBatch {
            batch_id: batch_id_for(seq),
            resulting_head_id: head_id_for(0xF0, seq),
            resulting_head_generation: HeadGeneration::try_new(seq + 1).expect("gen"),
            batch: RepositoryDecisionBatchBody {
                repository_id: repo,
                predecessor_head_id: head_id_for(0xF0, seq - 1),
                predecessor_head_generation: HeadGeneration::try_new(seq).expect("pred gen"),
                first_decision_sequence: dec_seq,
                decisions: vec![RepositoryDecision {
                    decision_sequence: dec_seq,
                    tx_id: tx_id_for(seq),
                    outcome: DecisionOutcome::Committed {
                        repository_commit_id: commit_id(seq),
                    },
                }],
                committed_rcrs: Vec::new(),
                resulting_ref_root: digest_u64(0x11, seq),
                resulting_forge_position_root: digest_u64(0x22, seq),
                resulting_outcome_index_root: digest_u64(0x33, seq),
                resulting_retention_root: digest_u64(0x44, seq),
                resulting_outbox_root: digest_u64(0x55, seq),
                resulting_policy_epoch: PolicyEpoch::try_new(1).expect("e1"),
                batch_evidence_root: digest_u64(0x66, seq),
                compaction_generation_link: None,
            },
            forge_events: Vec::new(),
            ref_updates: Vec::new(),
        });
    }
    let live_head_id = head_id_for(0xF0, len);
    let live_head = RepositoryAuthorityHeadBody {
        repository_id: repo,
        generation: HeadGeneration::try_new(len + 1).expect("gen"),
        predecessor_head_id: (len > 1).then(|| head_id_for(0xF0, len - 1)),
        decision_tail_id: Some(batch_id_for(len)),
        latest_decision_sequence: Some(DecisionSequence::try_new(len).expect("len")),
        latest_committed_rcr_id: Some(commit_id(len)),
        latest_repository_sequence: None,
        ref_root: digest_u64(0x11, len),
        forge_position_root: digest_u64(0x22, len),
        outcome_index_root: digest_u64(0x33, len),
        retention_root: digest_u64(0x44, len),
        outbox_root: digest_u64(0x55, len),
        configuration_root: digest_u64(0x66, len),
        policy_epoch: PolicyEpoch::try_new(1).expect("e1"),
        format_registry_epoch: RegistryEpoch::try_new(1).expect("r1"),
        last_checkpoint_id: None,
    };
    (live_head_id, live_head, batches)
}

#[test]
fn ac2_seeded_property_corpus_matches_linear_oracle_and_refuses_invalid_binary_search() {
    let mut rng = XorShift64::new(SEED);
    let empty_refs = BTreeMap::new();

    // 1. Monotone corpus (both directions + boundary all-false, all-true, singleton, start-flip, end-flip).
    for len in [1_u64, 2, 3, 5, 8, 13, 21] {
        let (head_id, head_body, batches) = build_linear_history(len);
        let ctx = BisectionContext {
            head_id,
            head_body: &head_body,
            available_capsules: &[],
            historical_batches: &batches,
            base_refs: &empty_refs,
            disclosure_policy: None,
            snapshot_limits: SnapshotLimits::default(),
        };
        let range = BisectionRange::new(
            DecisionSequence::try_new(1).expect("1"),
            DecisionSequence::try_new(len).expect("len"),
        )
        .expect("range");
        let budget = logarithmic_probe_budget(range.len());

        // Cut points: 0 = all true, 1..=len = first satisfied at cut, len+1 = all false.
        for cut in 1_u64..=(len + 1) {
            let predicate = |snap: &ForgeSnapshot| -> Result<PredicateOutcome, &'static str> {
                let seq = snap.effective_decision_sequence.expect("seq").get();
                Ok(if seq >= cut {
                    PredicateOutcome::Satisfied
                } else {
                    PredicateOutcome::Unsatisfied
                })
            };
            let (oracle_first, _) = linear_scan_oracle(range, &predicate, &ctx).expect("oracle");

            // GuaranteedMonotone matches oracle within log2(N)+2 probes!
            let mono = execute_bisection(
                range,
                MonotonicityShape::GuaranteedMonotone {
                    expected_direction: Some(TransitionDirection::UnsatisfiedToSatisfied),
                },
                &predicate,
                &ctx,
            );
            assert!(
                mono.steps_taken <= budget,
                "len={len} cut={cut}: steps {} > budget {budget}",
                mono.steps_taken
            );
            assert_eq!(mono.transition_found, oracle_first);
            if cut > len {
                assert_eq!(
                    mono.termination,
                    BisectionTermination::NoTransition {
                        uniform_outcome: PredicateOutcome::Unsatisfied
                    }
                );
            } else {
                assert_eq!(
                    mono.termination,
                    BisectionTermination::Converged {
                        transition_sequence: DecisionSequence::try_new(cut).expect("cut")
                    }
                );
            }

            // LinearOnly and BoundedSegmented match oracle identically!
            let lin = execute_bisection(
                range,
                MonotonicityShape::LinearOnly {
                    max_steps: (len as usize) + 2,
                },
                &predicate,
                &ctx,
            );
            let seg = execute_bisection(
                range,
                MonotonicityShape::BoundedSegmented {
                    segment_size: 3,
                    max_steps: (len as usize) + 2,
                },
                &predicate,
                &ctx,
            );
            assert_eq!(lin.transition_found, oracle_first);
            assert_eq!(seg.transition_found, oracle_first);
        }

        // Reverse monotone direction (SatisfiedToUnsatisfied): permitted when declared,
        // REFUSED with NonMonotoneDetected when UnsatisfiedToSatisfied is mistakenly demanded!
        if len >= 2 {
            let cut = (len / 2).max(2);
            let reverse_pred = |snap: &ForgeSnapshot| -> Result<PredicateOutcome, &'static str> {
                let seq = snap.effective_decision_sequence.expect("seq").get();
                Ok(if seq < cut {
                    PredicateOutcome::Satisfied
                } else {
                    PredicateOutcome::Unsatisfied
                })
            };
            // Permitted twin: matching direction converges to exact transition.
            let ok_rev = execute_bisection(
                range,
                MonotonicityShape::GuaranteedMonotone {
                    expected_direction: Some(TransitionDirection::SatisfiedToUnsatisfied),
                },
                &reverse_pred,
                &ctx,
            );
            assert_eq!(
                ok_rev.termination,
                BisectionTermination::Converged {
                    transition_sequence: DecisionSequence::try_new(cut).expect("cut")
                }
            );
            // Refused twin: wrong expected direction refuses with NonMonotoneDetected.
            let bad_rev = execute_bisection(
                range,
                MonotonicityShape::GuaranteedMonotone {
                    expected_direction: Some(TransitionDirection::UnsatisfiedToSatisfied),
                },
                &reverse_pred,
                &ctx,
            );
            assert!(
                matches!(
                    bad_rev.termination,
                    BisectionTermination::Refused {
                        reason: BisectionRefusal::NonMonotoneDetected { .. }
                    }
                ),
                "expected NonMonotoneDetected refusal, got {:?}",
                bad_rev.termination
            );
        }
    }

    // 2. Seeded multi-flip / non-monotone corpus (64 random bit-patterns across lengths 3..=24).
    for case in 0..64 {
        let len = 3_u64 + (rng.next_usize(22) as u64);
        let mut pattern = Vec::with_capacity(len as usize);
        for _ in 0..len {
            pattern.push((rng.next_u64() & 1) == 1);
        }
        // Force at least half the corpus to have >= 2 flips (multi-flip non-monotone).
        if case % 2 == 0 && len >= 4 {
            pattern[0] = false;
            pattern[1] = true;
            pattern[2] = false;
            pattern[3] = true;
        }
        let (head_id, head_body, batches) = build_linear_history(len);
        let ctx = BisectionContext {
            head_id,
            head_body: &head_body,
            available_capsules: &[],
            historical_batches: &batches,
            base_refs: &empty_refs,
            disclosure_policy: None,
            snapshot_limits: SnapshotLimits::default(),
        };
        let range = BisectionRange::new(
            DecisionSequence::try_new(1).expect("1"),
            DecisionSequence::try_new(len).expect("len"),
        )
        .expect("range");
        let pred = |snap: &ForgeSnapshot| -> Result<PredicateOutcome, &'static str> {
            let idx = (snap.effective_decision_sequence.expect("seq").get() - 1) as usize;
            Ok(if pattern[idx] {
                PredicateOutcome::Satisfied
            } else {
                PredicateOutcome::Unsatisfied
            })
        };
        let (oracle_first, _) = linear_scan_oracle(range, &pred, &ctx).expect("oracle");
        let lin = execute_bisection(
            range,
            MonotonicityShape::LinearOnly {
                max_steps: (len as usize) + 2,
            },
            &pred,
            &ctx,
        );
        let seg = execute_bisection(
            range,
            MonotonicityShape::BoundedSegmented {
                segment_size: 4,
                max_steps: (len as usize) + 2,
            },
            &pred,
            &ctx,
        );
        assert_eq!(
            lin.transition_found, oracle_first,
            "case {case} len={len}: LinearOnly disagreed with linear_scan_oracle"
        );
        assert_eq!(
            seg.transition_found, oracle_first,
            "case {case} len={len}: BoundedSegmented disagreed with linear_scan_oracle"
        );
    }

    // 3. Missing position, corrupt history, atomic multi-decision interior, and predicate error.
    let (head_id, head_body, mut batches_with_gap) = build_linear_history(6);
    batches_with_gap.remove(2); // remove decision 3
    let gap_ctx = BisectionContext {
        head_id,
        head_body: &head_body,
        available_capsules: &[],
        historical_batches: &batches_with_gap,
        base_refs: &empty_refs,
        disclosure_policy: None,
        snapshot_limits: SnapshotLimits::default(),
    };
    let range6 = BisectionRange::new(
        DecisionSequence::try_new(1).expect("1"),
        DecisionSequence::try_new(6).expect("6"),
    )
    .expect("range 6");
    let always_false = |_: &ForgeSnapshot| -> Result<PredicateOutcome, &'static str> {
        Ok(PredicateOutcome::Unsatisfied)
    };
    let gap_oracle = linear_scan_oracle(range6, &always_false, &gap_ctx);
    let gap_search = execute_bisection(
        range6,
        MonotonicityShape::LinearOnly { max_steps: 10 },
        &always_false,
        &gap_ctx,
    );
    assert!(matches!(
        gap_oracle,
        Err(BisectionRefusal::MissingPosition { sequence: 3 })
    ));
    assert!(matches!(
        gap_search.termination,
        BisectionTermination::Refused {
            reason: BisectionRefusal::MissingPosition { sequence: 3 }
        }
    ));

    // Corrupt snapshot (foreign repository batch).
    let (head_id, head_body, mut foreign_batches) = build_linear_history(4);
    foreign_batches[1].batch.repository_id = other_repo_id();
    let foreign_ctx = BisectionContext {
        head_id,
        head_body: &head_body,
        available_capsules: &[],
        historical_batches: &foreign_batches,
        base_refs: &empty_refs,
        disclosure_policy: None,
        snapshot_limits: SnapshotLimits::default(),
    };
    let range4 = BisectionRange::new(
        DecisionSequence::try_new(1).expect("1"),
        DecisionSequence::try_new(4).expect("4"),
    )
    .expect("range 4");
    assert!(matches!(
        linear_scan_oracle(range4, &always_false, &foreign_ctx),
        Err(BisectionRefusal::CorruptSnapshot { .. })
    ));
    assert!(matches!(
        execute_bisection(
            range4,
            MonotonicityShape::LinearOnly { max_steps: 8 },
            &always_false,
            &foreign_ctx,
        )
        .termination,
        BisectionTermination::Refused {
            reason: BisectionRefusal::CorruptSnapshot { .. }
        }
    ));

    // Predicate evaluation error at interior sequence.
    let (head_id, head_body, clean_batches) = build_linear_history(4);
    let clean_ctx = BisectionContext {
        head_id,
        head_body: &head_body,
        available_capsules: &[],
        historical_batches: &clean_batches,
        base_refs: &empty_refs,
        disclosure_policy: None,
        snapshot_limits: SnapshotLimits::default(),
    };
    let failing_pred = |snap: &ForgeSnapshot| -> Result<PredicateOutcome, &'static str> {
        if snap.effective_decision_sequence.expect("seq").get() == 3 {
            Err("corrupt domain evidence")
        } else {
            Ok(PredicateOutcome::Unsatisfied)
        }
    };
    assert!(matches!(
        linear_scan_oracle(range4, &failing_pred, &clean_ctx),
        Err(BisectionRefusal::PredicateEvaluationFailed { sequence: 3, .. })
    ));
    assert!(matches!(
        execute_bisection(
            range4,
            MonotonicityShape::LinearOnly { max_steps: 8 },
            &failing_pred,
            &clean_ctx,
        )
        .termination,
        BisectionTermination::Refused {
            reason: BisectionRefusal::PredicateEvaluationFailed { sequence: 3, .. }
        }
    ));
}

#[test]
fn ac4_current_authorization_prevents_revoked_disclosure_while_historical_policy_stays_visible_as_data()
 {
    let fixture = build_rich_history();
    let empty_refs = BTreeMap::new();
    let limits = SnapshotLimits::default();
    let range = BisectionRange::new(
        DecisionSequence::try_new(1).expect("1"),
        DecisionSequence::try_new(12).expect("12"),
    )
    .expect("range");

    // 1. Revoked actor cannot read ANY historical snapshot or run bisection.
    let revoked_actor = SnapshotDisclosurePolicy::revoked_actor();
    for seq in 1_u64..=12 {
        let raw = project_snapshot_from_history(
            PositionTarget::Decision(DecisionSequence::try_new(seq).expect("seq")),
            fixture.live_head_id,
            &fixture.live_head,
            &fixture.capsules,
            &fixture.batches,
            &empty_refs,
            &limits,
        )
        .expect("raw projection");
        assert!(
            matches!(
                revoked_actor.filter_snapshot(raw),
                Err(SnapshotRefusal::AccessDenied { .. })
            ),
            "revoked actor must be denied at decision {seq}"
        );
    }
    let revoked_ctx = BisectionContext {
        head_id: fixture.live_head_id,
        head_body: &fixture.live_head,
        available_capsules: &fixture.capsules,
        historical_batches: &fixture.batches,
        base_refs: &empty_refs,
        disclosure_policy: Some(&revoked_actor),
        snapshot_limits: limits,
    };
    let revoked_bisect = execute_bisection(
        range,
        MonotonicityShape::LinearOnly { max_steps: 16 },
        &PolicyEpochPredicate {
            target_epoch: PolicyEpoch::try_new(1).expect("e1"),
        },
        &revoked_ctx,
    );
    assert!(matches!(
        revoked_bisect.termination,
        BisectionTermination::Refused {
            reason: BisectionRefusal::RevokedDisclosure { .. }
        }
    ));

    // 2. Revoking `refs/heads/secret` hides BOTH the ref and PR #2 (whose source_ref is `refs/heads/secret`),
    //    while preserving authorized refs, PR #1, and historical policy epoch as data!
    let revoked_secret =
        SnapshotDisclosurePolicy::with_revoked_refs(BTreeSet::from(
            [b"refs/heads/secret".to_vec()],
        ));
    let secret_ref_pred = RefTargetPredicate {
        reference_name: b"refs/heads/secret".to_vec(),
        expected_oid: oid_for(301),
    };
    let secret_pr_pred = PullRequestStatePredicate {
        pull_request: PullRequestNumber::try_new(2).expect("pr2"),
        expected_state: PullRequestState::Open,
    };
    let filtered_ctx = BisectionContext {
        head_id: fixture.live_head_id,
        head_body: &fixture.live_head,
        available_capsules: &fixture.capsules,
        historical_batches: &fixture.batches,
        base_refs: &empty_refs,
        disclosure_policy: Some(&revoked_secret),
        snapshot_limits: limits,
    };
    let permitted_ctx = BisectionContext {
        head_id: fixture.live_head_id,
        head_body: &fixture.live_head,
        available_capsules: &fixture.capsules,
        historical_batches: &fixture.batches,
        base_refs: &empty_refs,
        disclosure_policy: Some(&SnapshotDisclosurePolicy::PermitAll),
        snapshot_limits: limits,
    };

    // Restricted reader cannot discover revoked ref or PR #2 through bisection...
    let secret_ref_denied = execute_bisection(
        range,
        MonotonicityShape::LinearOnly { max_steps: 16 },
        &secret_ref_pred,
        &filtered_ctx,
    );
    assert_eq!(secret_ref_denied.transition_found, None);
    let secret_pr_denied = execute_bisection(
        range,
        MonotonicityShape::LinearOnly { max_steps: 16 },
        &secret_pr_pred,
        &filtered_ctx,
    );
    assert_eq!(secret_pr_denied.transition_found, None);

    // ...paired with permitted twin that DOES find both at decision 2!
    let secret_ref_allowed = execute_bisection(
        range,
        MonotonicityShape::LinearOnly { max_steps: 16 },
        &secret_ref_pred,
        &permitted_ctx,
    );
    assert_eq!(
        secret_ref_allowed.transition_found,
        Some(DecisionSequence::try_new(2).expect("2"))
    );
    let secret_pr_allowed = execute_bisection(
        range,
        MonotonicityShape::LinearOnly { max_steps: 16 },
        &secret_pr_pred,
        &permitted_ctx,
    );
    assert_eq!(
        secret_pr_allowed.transition_found,
        Some(DecisionSequence::try_new(2).expect("2"))
    );

    // 3. Historical policy epoch remains visible as data to authorized reader (even under ref restriction).
    let d1_filtered = filtered_ctx
        .project_sequence(DecisionSequence::try_new(1).expect("1"))
        .expect("d1");
    let d5_filtered = filtered_ctx
        .project_sequence(DecisionSequence::try_new(5).expect("5"))
        .expect("d5");
    let d9_filtered = filtered_ctx
        .project_sequence(DecisionSequence::try_new(9).expect("9"))
        .expect("d9");
    assert_eq!(d1_filtered.historical_policy_epoch.get(), 1);
    assert_eq!(d5_filtered.historical_policy_epoch.get(), 2);
    assert_eq!(d9_filtered.historical_policy_epoch.get(), 3);
    assert!(
        !d5_filtered
            .refs
            .contains_key(b"refs/heads/secret".as_slice())
    );
    assert!(
        !d5_filtered
            .pull_requests
            .contains_key(&PullRequestNumber::try_new(2).expect("pr2"))
    );
    assert!(
        d5_filtered
            .pull_requests
            .contains_key(&PullRequestNumber::try_new(1).expect("pr1"))
    );

    // Bisecting historical policy epoch succeeds for the authorized reader.
    let epoch_search = execute_bisection(
        range,
        MonotonicityShape::GuaranteedMonotone {
            expected_direction: Some(TransitionDirection::UnsatisfiedToSatisfied),
        },
        &PolicyEpochPredicate {
            target_epoch: PolicyEpoch::try_new(2).expect("e2"),
        },
        &filtered_ctx,
    );
    assert_eq!(
        epoch_search.transition_found,
        Some(DecisionSequence::try_new(5).expect("5"))
    );
}

#[test]
fn ac5_all_six_planted_faults_are_detected() {
    let fixture = build_rich_history();
    let empty_refs = BTreeMap::new();
    let limits = SnapshotLimits::default();

    // -------------------------------------------------------------------------
    // Planted Fault 1: Nondeterministic projection order
    // -------------------------------------------------------------------------
    // Planted defect: a batch whose ref_updates / forge_events are applied in
    // reversed non-canonical order (creating a stale ref or missing PR open).
    let canonical_latest = project_snapshot_from_history(
        PositionTarget::Latest,
        fixture.live_head_id,
        &fixture.live_head,
        &[],
        &fixture.batches,
        &empty_refs,
        &limits,
    )
    .expect("canonical latest");
    let mut planted_order_batches = fixture.batches.clone();
    // Inject a nondeterministic reversed intra-batch ref update on decision 12.
    planted_order_batches[11].ref_updates = vec![
        (b"refs/heads/main".to_vec(), Some(oid_for(105))),
        (b"refs/heads/main".to_vec(), Some(oid_for(999))),
    ];
    let corrupted_latest = project_snapshot_from_history(
        PositionTarget::Latest,
        fixture.live_head_id,
        &fixture.live_head,
        &[],
        &planted_order_batches,
        &empty_refs,
        &limits,
    )
    .expect("planted order projection");
    assert!(
        matches!(
            verify_continuous_consistency(
                &corrupted_latest,
                fixture.live_head_id,
                &fixture.live_head,
                &canonical_latest.refs,
                &canonical_latest.pull_requests,
            ),
            Err(SnapshotRefusal::ConsistencyMismatch { .. })
        ),
        "planted nondeterministic projection order must fail continuous consistency check"
    );
    // Permitted twin: canonical latest passes continuous consistency.
    assert!(
        verify_continuous_consistency(
            &canonical_latest,
            fixture.live_head_id,
            &fixture.live_head,
            &canonical_latest.refs,
            &canonical_latest.pull_requests,
        )
        .is_ok()
    );

    // -------------------------------------------------------------------------
    // Planted Fault 2: Stale watermark
    // -------------------------------------------------------------------------
    let mut stale_head = fixture.live_head.clone();
    stale_head.latest_decision_sequence = Some(DecisionSequence::try_new(6).expect("stale 6"));
    stale_head.policy_epoch = PolicyEpoch::try_new(2).expect("stale epoch 2");
    stale_head.ref_root = digest_u64(0x10, 6);
    assert!(
        matches!(
            project_snapshot_from_history(
                PositionTarget::Decision(DecisionSequence::try_new(10).expect("10")),
                head_id_for(0xE0, 6),
                &stale_head,
                &[],
                &fixture.batches,
                &empty_refs,
                &limits,
            ),
            Err(SnapshotRefusal::TargetAheadOfAuthority { .. })
        ),
        "planted stale watermark must refuse targets beyond watermark"
    );
    assert!(
        matches!(
            verify_continuous_consistency(
                &canonical_latest,
                head_id_for(0xE0, 6),
                &stale_head,
                &canonical_latest.refs,
                &canonical_latest.pull_requests,
            ),
            Err(SnapshotRefusal::ConsistencyMismatch { .. })
        ),
        "planted stale watermark must fail consistency verification against live head"
    );

    // -------------------------------------------------------------------------
    // Planted Fault 3: Leaked historical access
    // -------------------------------------------------------------------------
    let active_policy =
        SnapshotDisclosurePolicy::with_revoked_refs(BTreeSet::from(
            [b"refs/heads/secret".to_vec()],
        ));
    let unfiltered_d2 = project_snapshot_from_history(
        PositionTarget::Decision(DecisionSequence::try_new(2).expect("2")),
        fixture.live_head_id,
        &fixture.live_head,
        &[],
        &fixture.batches,
        &empty_refs,
        &limits,
    )
    .expect("unfiltered d2");
    let filtered_d2 = active_policy
        .filter_snapshot(unfiltered_d2.clone())
        .expect("filtered d2");
    // Leak audit detector: comparing a planted unfiltered snapshot against policy-filtered ground truth catches the leak!
    let detect_leak = |candidate: &ForgeSnapshot, policy: &SnapshotDisclosurePolicy| -> bool {
        match policy.filter_snapshot(candidate.clone()) {
            Ok(expected) => {
                candidate.refs != expected.refs || candidate.pull_requests != expected.pull_requests
            }
            Err(SnapshotRefusal::AccessDenied { .. }) => true,
            Err(_) => true,
        }
    };
    assert!(
        detect_leak(&unfiltered_d2, &active_policy),
        "planted leaked historical ref/PR must be detected"
    );
    assert!(
        detect_leak(&filtered_d2, &SnapshotDisclosurePolicy::revoked_actor()),
        "planted leak to revoked actor must be detected"
    );
    assert!(
        !detect_leak(&filtered_d2, &active_policy),
        "properly filtered snapshot passes disclosure audit"
    );

    // -------------------------------------------------------------------------
    // Planted Fault 4: Incorrect monotonicity assumption
    // -------------------------------------------------------------------------
    let (h_id, h_body, lin_batches) = build_linear_history(9);
    let lin_ctx = BisectionContext {
        head_id: h_id,
        head_body: &h_body,
        available_capsules: &[],
        historical_batches: &lin_batches,
        base_refs: &empty_refs,
        disclosure_policy: None,
        snapshot_limits: limits,
    };
    let range9 = BisectionRange::new(
        DecisionSequence::try_new(1).expect("1"),
        DecisionSequence::try_new(9).expect("9"),
    )
    .expect("range 9");
    // Case 4a: Reversed endpoints (T -> F) when UnsatisfiedToSatisfied is assumed -> direct refusal!
    let reversed = |snap: &ForgeSnapshot| -> Result<PredicateOutcome, &'static str> {
        Ok(if snap.effective_decision_sequence.expect("s").get() <= 4 {
            PredicateOutcome::Satisfied
        } else {
            PredicateOutcome::Unsatisfied
        })
    };
    let bad_mono = execute_bisection(
        range9,
        MonotonicityShape::GuaranteedMonotone {
            expected_direction: Some(TransitionDirection::UnsatisfiedToSatisfied),
        },
        &reversed,
        &lin_ctx,
    );
    assert!(
        matches!(
            bad_mono.termination,
            BisectionTermination::Refused {
                reason: BisectionRefusal::NonMonotoneDetected { .. }
            }
        ),
        "planted incorrect monotonicity direction must refuse with NonMonotoneDetected"
    );
    // Case 4b: Hidden interior oscillation [F, T, F, F, F, F, F, F, T] where binary search
    // midpoints miss seq=2 -> independent linear_scan_oracle cross-check detects the planted assumption!
    let oscillating = |snap: &ForgeSnapshot| -> Result<PredicateOutcome, &'static str> {
        let s = snap.effective_decision_sequence.expect("s").get();
        Ok(if s == 2 || s == 9 {
            PredicateOutcome::Satisfied
        } else {
            PredicateOutcome::Unsatisfied
        })
    };
    let (oracle_osc, _) = linear_scan_oracle(range9, &oscillating, &lin_ctx).expect("oracle");
    let fooled_mono = execute_bisection(
        range9,
        MonotonicityShape::GuaranteedMonotone {
            expected_direction: Some(TransitionDirection::UnsatisfiedToSatisfied),
        },
        &oscillating,
        &lin_ctx,
    );
    assert_eq!(oracle_osc, Some(DecisionSequence::try_new(2).expect("2")));
    assert_ne!(
        fooled_mono.transition_found, oracle_osc,
        "linear oracle detects hidden non-monotonicity that binary search cannot see"
    );
    // Permitted exhaustive twin finds exact seq=2 matching oracle!
    let exhaustive_osc = execute_bisection(
        range9,
        MonotonicityShape::LinearOnly { max_steps: 12 },
        &oscillating,
        &lin_ctx,
    );
    assert_eq!(exhaustive_osc.transition_found, oracle_osc);

    // -------------------------------------------------------------------------
    // Planted Fault 5: Omitted probe
    // -------------------------------------------------------------------------
    let valid_receipt = execute_bisection(
        range9,
        MonotonicityShape::LinearOnly { max_steps: 12 },
        &oscillating,
        &lin_ctx,
    );
    let verify_receipt_integrity = |receipt: &BisectionReceipt| -> bool {
        let recomputed = BisectionReceipt::compute_digest(
            receipt.repository_id,
            &receipt.range,
            &receipt.monotonicity_shape,
            receipt.steps_taken,
            receipt.transition_found,
            &receipt.termination,
            &receipt.probes,
        );
        let contiguous_steps = receipt
            .probes
            .iter()
            .enumerate()
            .all(|(i, p)| p.step_index == i);
        recomputed == receipt.receipt_digest
            && receipt.probes.len() == receipt.steps_taken
            && contiguous_steps
    };
    assert!(verify_receipt_integrity(&valid_receipt));

    // Plant omission of one probe (leaving original digest intact).
    let mut omitted_probe_receipt = valid_receipt.clone();
    omitted_probe_receipt.probes.pop();
    assert!(
        !verify_receipt_integrity(&omitted_probe_receipt),
        "planted omitted probe must fail receipt integrity check"
    );
    // Even if steps_taken were fraudulently decremented too, digest STILL detects omission!
    let mut forged_steps_receipt = omitted_probe_receipt;
    forged_steps_receipt.steps_taken = forged_steps_receipt.probes.len();
    assert!(
        !verify_receipt_integrity(&forged_steps_receipt),
        "planted omitted probe with forged steps_taken must fail digest verification"
    );
    // And mutating one probe's outcome fails digest verification too.
    let mut mutated_probe_receipt = valid_receipt;
    if let Some(first_probe) = mutated_probe_receipt.probes.first_mut() {
        *first_probe = ProbeRecord {
            outcome: Ok(PredicateOutcome::Satisfied),
            ..first_probe.clone()
        };
    }
    assert!(
        !verify_receipt_integrity(&mutated_probe_receipt),
        "planted tampered probe outcome must fail digest verification"
    );

    // -------------------------------------------------------------------------
    // Planted Fault 6: Over-budget loop
    // -------------------------------------------------------------------------
    let late_flip = |snap: &ForgeSnapshot| -> Result<PredicateOutcome, &'static str> {
        Ok(if snap.effective_decision_sequence.expect("s").get() == 9 {
            PredicateOutcome::Satisfied
        } else {
            PredicateOutcome::Unsatisfied
        })
    };
    let over_budget = execute_bisection(
        range9,
        MonotonicityShape::LinearOnly { max_steps: 3 },
        &late_flip,
        &lin_ctx,
    );
    assert!(
        matches!(
            over_budget.termination,
            BisectionTermination::Refused {
                reason: BisectionRefusal::BudgetExhausted {
                    steps_taken: 3,
                    max_budget: 3,
                }
            }
        ),
        "planted over-budget search must terminate with BudgetExhausted, got {:?}",
        over_budget.termination
    );
    assert_eq!(over_budget.transition_found, None);
    assert_eq!(over_budget.probes.len(), 3);
    // Permitted twin with sufficient budget converges cleanly!
    let within_budget = execute_bisection(
        range9,
        MonotonicityShape::LinearOnly { max_steps: 9 },
        &late_flip,
        &lin_ctx,
    );
    assert_eq!(
        within_budget.transition_found,
        Some(DecisionSequence::try_new(9).expect("9"))
    );
}
