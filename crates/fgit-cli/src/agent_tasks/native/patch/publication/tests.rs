use super::*;
use fgit_admission::{CommandOutcome, SessionMapping};
use fgit_authority::TerminalOutcome;
use fgit_types::hash::{DigestAlgorithmId, DigestBytes};
use fgit_types::{
    CANONICAL_CODEC_VERSION, DecisionSequence, RefusalCode, RefusalRecordId, RepositoryCommitId,
    TxId,
};

fn result(committed: bool) -> AdmissionResult {
    let algorithm = DigestAlgorithmId::try_new(2).unwrap();
    let digest = DigestBytes::try_new(&[0x42; 32]).unwrap();
    let tx_id = TxId::from_digest(algorithm, CANONICAL_CODEC_VERSION, digest);
    let outcome = if committed {
        DecisionOutcome::Committed {
            repository_commit_id: RepositoryCommitId::from_digest(
                algorithm,
                CANONICAL_CODEC_VERSION,
                digest,
            ),
        }
    } else {
        DecisionOutcome::Refused {
            code: RefusalCode::ExpectedOldRefMismatch,
            refusal_record_id: RefusalRecordId::from_digest(
                algorithm,
                CANONICAL_CODEC_VERSION,
                digest,
            ),
        }
    };
    AdmissionResult {
        session: SessionMapping {
            atomic: true,
            tx_ids: vec![tx_id],
        },
        commands: vec![CommandOutcome {
            tx_id,
            terminal: TerminalOutcome {
                decision_sequence: DecisionSequence::FIRST,
                outcome,
            },
        }],
    }
}

fn report() -> Report {
    let mut report = Report {
        body: object([("status", text("not_started"))]),
        exit: 2,
        activation_expiry: None,
    };
    begin(&mut report);
    report
}

fn field<'a>(report: &'a Report, name: &str) -> &'a Value {
    &report.body.object().unwrap()[name]
}

#[test]
fn exact_canonical_commit_and_refusal_remain_distinct_on_recovery() {
    for committed in [true, false] {
        let mut fresh = report();
        terminal(&mut fresh, result(committed), false).unwrap();
        let mut recovered = report();
        terminal(&mut recovered, result(committed), true).unwrap();
        assert_eq!(fresh.exit, if committed { 0 } else { 2 });
        assert_eq!(recovered.exit, fresh.exit);
        assert_eq!(
            field(&fresh, "publication_terminal"),
            field(&recovered, "publication_terminal")
        );
        assert_eq!(
            field(&recovered, "publication_outcome_known"),
            &Value::Bool(true)
        );
        assert_eq!(
            field(&recovered, "publication_recovered"),
            &Value::Bool(true)
        );
        assert_eq!(
            field(&recovered, "repository_published"),
            &Value::Bool(committed)
        );
        assert_eq!(
            field(&recovered, "publication_authorized"),
            &Value::Bool(false)
        );
        assert_eq!(
            field(&recovered, "publication_dispatched"),
            &Value::Bool(false)
        );
        assert_eq!(
            field(&recovered, "status"),
            &text(if committed {
                "publication_recovered"
            } else {
                "refused_publication_recovered"
            })
        );
    }
}

#[test]
fn ambiguous_native_mapping_never_claims_commit_or_noncommit() {
    for malformed in 0..4 {
        let mut invalid = result(true);
        match malformed {
            0 => invalid.commands.clear(),
            1 => invalid.commands.push(invalid.commands[0]),
            2 => invalid.session.atomic = false,
            _ => invalid.session.tx_ids.clear(),
        }
        let mut report = report();
        assert!(terminal(&mut report, invalid, false).is_err());
        assert_eq!(report.exit, 4);
        assert_eq!(field(&report, "repository_published"), &Value::Null);
        assert_eq!(
            field(&report, "publication_outcome_known"),
            &Value::Bool(false)
        );
        assert_eq!(field(&report, "publication_terminal"), &Value::Null);
    }
}

#[test]
fn known_canonical_commit_survives_later_custody_and_command_errors() {
    let mut report = report();
    terminal(&mut report, result(true), false).unwrap();
    let observed = field(&report, "publication_terminal").clone();
    report.finish("publication_needs_reconciliation", 4);
    report.error("task custody changed or node cleanup failed after admission");
    assert_eq!(report.exit, 4);
    assert_eq!(field(&report, "complete"), &Value::Bool(false));
    assert_eq!(
        field(&report, "publication_outcome_known"),
        &Value::Bool(true)
    );
    assert_eq!(field(&report, "repository_published"), &Value::Bool(true));
    assert_eq!(field(&report, "publication_terminal"), &observed);
}
