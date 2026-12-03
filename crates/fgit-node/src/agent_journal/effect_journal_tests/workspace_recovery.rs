//! Actual production file custody over real broker-produced workspace frames.
//! Reference authority supplies the original run; this is not a whole-node gate.

use super::super::settlement::FileRefTransactionSettlement;
use super::*;
use fgit_agent::workspace_effect::{
    PreparedWorkspaceAcknowledgement, WORKSPACE_EFFECT_OPERATIONS, WorkspaceEffectOutcome,
    WorkspaceEffectOutput, WorkspaceEffectRequest, WorkspaceFailureReason,
    prepare_recovered_workspace_acknowledgement,
};
use fgit_types::{GitOid, GitOidSha256};

struct Fixture {
    scratch: Scratch,
    run: IntentRun,
    effect: WorkspaceEffectRequest,
    outcome: WorkspaceEffectOutcome,
    receipt: [u8; 32],
    before: EffectJournalPosition,
    after: EffectJournalPosition,
    bytes: Vec<u8>,
}

impl Fixture {
    fn new(failed: bool) -> Self {
        let scratch = Scratch::new();
        let original = run();
        let cost = ResourceVector::from_grades(&[(Grade::Bytes, 4096), (Grade::CpuMicros, 1000)]);
        let run = IntentRun::new_authenticated(
            original.run_id(),
            original.authority_read_receipt().unwrap().clone(),
            ClassSet::from_classes(&WORKSPACE_EFFECT_OPERATIONS),
            cost,
            original.expiry(),
        )
        .unwrap();
        let sink =
            native_file::FileEffectJournal::create(&scratch.0, &run, Box::new(|| Ok(()))).unwrap();
        let mut broker = CurrentAuthorityRevocationCheckedEffectBroker::open_with_journal(
            run.clone(),
            RegionId::new(91),
            AgentInstanceId::new(92),
            Box::new(sink),
        )
        .unwrap();
        let cap = Capability::issue(
            CapabilityId::new(93),
            run.allowed_operation_classes(),
            cost,
            LogicalTime::new(1),
            run.expiry(),
        )
        .unwrap();
        let oid = |byte| GitOid::Sha256(GitOidSha256::from_bytes([byte; 32]));
        let effect = WorkspaceEffectRequest::new(EffectId::new(94), None, oid(1), [0x51; 32], cost);
        let started = broker
            .reserve_workspace_effect(&cap, LogicalTime::new(10), effect)
            .unwrap()
            .start(LogicalTime::new(11))
            .unwrap();
        let before = broker.durable_position().unwrap().unwrap();
        let receipt = if failed {
            started
                .fail(
                    WorkspaceFailureReason::Refused,
                    b"actual retained failure fixture",
                )
                .unwrap()
        } else {
            started
                .finish(
                    WorkspaceEffectOutput::from_retained_bytes(
                        oid(2),
                        oid(3),
                        b"actual retained candidate fixture",
                        b"actual retained receipt fixture",
                    )
                    .unwrap(),
                )
                .unwrap()
        };
        let after = broker.durable_position().unwrap().unwrap();
        let outcome = *receipt.outcome();
        let receipt = *receipt.commitment();
        assert!(broker.close().is_quiescent());
        let bytes = fs::read(native_file::journal_path(&scratch.0, &run)).unwrap();
        Self {
            scratch,
            run,
            effect,
            outcome,
            receipt,
            before,
            after,
            bytes,
        }
    }

    fn path(&self) -> PathBuf {
        native_file::journal_path(&self.scratch.0, &self.run)
    }

    fn prefix_with_suffix(&self, suffix: &[u8]) {
        // Test-only crash fixture. Production recovery never truncates files.
        let mut bytes = self.bytes[..self.before.bytes as usize].to_vec();
        bytes.extend_from_slice(suffix);
        fs::write(self.path(), bytes).unwrap();
    }

    fn prepare(&self, prefix: &RecoveredEffectJournal) -> PreparedWorkspaceAcknowledgement {
        prepare_recovered_workspace_acknowledgement(
            &self.run,
            prefix,
            &self.effect,
            self.outcome,
            &self.receipt,
            LogicalTime::new(1000),
        )
        .unwrap()
    }
}

#[test]
fn workspace_file_recovers_absent_partial_and_complete_matching_ack_after_expiry() {
    for failed in [false, true] {
        let fixture = Fixture::new(failed);
        let frame = &fixture.bytes[fixture.before.bytes as usize..];
        for length in [0, 1, 4, 5, frame.len() / 2, frame.len() - 1, frame.len()] {
            fixture.prefix_with_suffix(&frame[..length]);
            if length > 0 {
                // The ordinary complete-inventory reader still refuses an old
                // pin with any extra full or partial frame after it.
                assert!(
                    native_file::recover(
                        &fixture.scratch.0,
                        &fixture.run,
                        Some(fixture.before),
                        &|| Ok(())
                    )
                    .is_err()
                );
            }
            let (mut file, prefix) = FileRefTransactionSettlement::open(
                &fixture.scratch.0,
                &fixture.run,
                fixture.before,
                Box::new(|| Ok(())),
            )
            .unwrap();
            let prepared = fixture.prepare(&prefix);
            assert_eq!(prepared.frame(), frame);
            let settled = prepared.persist(&mut file).unwrap();
            assert_eq!(settled.after_position(), fixture.after);
            assert_eq!(settled.observation().outcome(), &fixture.outcome);
            assert_eq!(
                settled.observation().charged(),
                fixture.run.resource_budget()
            );
            drop(file);
            assert_eq!(fs::read(fixture.path()).unwrap(), fixture.bytes);
            let recovered = native_file::recover(
                &fixture.scratch.0,
                &fixture.run,
                Some(fixture.after),
                &|| Ok(()),
            )
            .unwrap();
            assert_eq!(
                recovered.records()[0].obligation_state,
                ObligationState::Acknowledged
            );
        }
    }
}

#[test]
fn workspace_file_acknowledged_retry_is_idempotent_and_still_takes_custody() {
    let fixture = Fixture::new(false);
    let (mut file, prefix) = FileRefTransactionSettlement::open(
        &fixture.scratch.0,
        &fixture.run,
        fixture.after,
        Box::new(|| Ok(())),
    )
    .unwrap();
    assert!(matches!(
        FileRefTransactionSettlement::open(
            &fixture.scratch.0,
            &fixture.run,
            fixture.after,
            Box::new(|| Ok(())),
        ),
        Err(native_file::AgentJournalHostRefusal::Busy)
    ));
    let prepared = fixture.prepare(&prefix);
    assert!(prepared.already_acknowledged());
    assert!(prepared.frame().is_empty());
    let settled = prepared.persist(&mut file).unwrap();
    assert!(settled.already_acknowledged());
    assert_eq!(settled.after_position(), fixture.after);
    assert_eq!(fs::read(fixture.path()).unwrap(), fixture.bytes);
}

#[test]
fn workspace_file_different_or_extra_suffix_refuses_without_overwrite() {
    let fixture = Fixture::new(false);
    let frame = &fixture.bytes[fixture.before.bytes as usize..];
    let mut changed = frame[..frame.len() / 2].to_vec();
    changed[4] ^= 0x80;
    let mut extra = frame.to_vec();
    extra.push(0);
    for suffix in [vec![0xff], changed, extra] {
        fixture.prefix_with_suffix(&suffix);
        let before = fs::read(fixture.path()).unwrap();
        let (mut file, prefix) = FileRefTransactionSettlement::open(
            &fixture.scratch.0,
            &fixture.run,
            fixture.before,
            Box::new(|| Ok(())),
        )
        .unwrap();
        let failure = fixture.prepare(&prefix).persist(&mut file).unwrap_err();
        assert_eq!(failure.reason(), EffectJournalPersistenceRefusal::Binding);
        assert_eq!(fs::read(fixture.path()).unwrap(), before);
    }
}

#[test]
fn workspace_file_post_sync_cancellation_requires_fresh_idempotent_retry() {
    let fixture = Fixture::new(false);
    fixture.prefix_with_suffix(&[]);
    let path = fixture.path();
    let after_bytes = fixture.after.bytes;
    let (mut file, prefix) = FileRefTransactionSettlement::open(
        &fixture.scratch.0,
        &fixture.run,
        fixture.before,
        Box::new(move || {
            if fs::metadata(&path).unwrap().len() == after_bytes {
                Err(EffectJournalPersistenceRefusal::Cancelled)
            } else {
                Ok(())
            }
        }),
    )
    .unwrap();
    let failure = fixture.prepare(&prefix).persist(&mut file).unwrap_err();
    assert_eq!(failure.reason(), EffectJournalPersistenceRefusal::Cancelled);
    assert_eq!(fs::read(fixture.path()).unwrap(), fixture.bytes);
    drop(file);
    let (mut file, prefix) = FileRefTransactionSettlement::open(
        &fixture.scratch.0,
        &fixture.run,
        fixture.before,
        Box::new(|| Ok(())),
    )
    .unwrap();
    assert_eq!(
        fixture
            .prepare(&prefix)
            .persist(&mut file)
            .unwrap()
            .after_position(),
        fixture.after
    );
}

#[test]
fn workspace_file_requires_full_original_run_and_exact_external_prefix() {
    let fixture = Fixture::new(false);
    let changed = IntentRun::new_authenticated(
        fixture.run.run_id(),
        fixture.run.authority_read_receipt().unwrap().clone(),
        fixture.run.allowed_operation_classes(),
        fixture.run.resource_budget(),
        LogicalTime::new(101),
    )
    .unwrap();
    assert!(
        FileRefTransactionSettlement::open(
            &fixture.scratch.0,
            &changed,
            fixture.before,
            Box::new(|| Ok(())),
        )
        .is_err()
    );
    let mut tail = fixture.before;
    tail.digest[0] ^= 1;
    assert!(
        FileRefTransactionSettlement::open(
            &fixture.scratch.0,
            &fixture.run,
            tail,
            Box::new(|| Ok(())),
        )
        .is_err()
    );
    assert_eq!(fs::read(fixture.path()).unwrap(), fixture.bytes);
}

#[test]
fn workspace_file_replaced_name_or_symlink_cannot_acknowledge_a_detached_inode() {
    use std::os::unix::fs::symlink;
    for link in [false, true] {
        let fixture = Fixture::new(false);
        fixture.prefix_with_suffix(&[]);
        let original = fs::read(fixture.path()).unwrap();
        let (mut file, prefix) = FileRefTransactionSettlement::open(
            &fixture.scratch.0,
            &fixture.run,
            fixture.before,
            Box::new(|| Ok(())),
        )
        .unwrap();
        let moved = fixture.path().with_extension("original");
        fs::rename(fixture.path(), &moved).unwrap();
        if link {
            symlink(&moved, fixture.path()).unwrap();
        } else {
            fs::write(fixture.path(), &original).unwrap();
        }
        let failure = fixture.prepare(&prefix).persist(&mut file).unwrap_err();
        assert_eq!(failure.reason(), EffectJournalPersistenceRefusal::Binding);
        assert_eq!(fs::read(&moved).unwrap(), original);
        assert_eq!(fs::read(fixture.path()).unwrap(), original);
        drop(file);
        if link {
            assert!(
                FileRefTransactionSettlement::open(
                    &fixture.scratch.0,
                    &fixture.run,
                    fixture.before,
                    Box::new(|| Ok(())),
                )
                .is_err()
            );
        }
    }
}
