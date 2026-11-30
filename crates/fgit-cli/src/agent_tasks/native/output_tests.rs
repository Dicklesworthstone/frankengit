//! Final response settlement only. The fixture fields represent an already
//! confirmed operation; they do not manufacture a native claim or authority.
use super::*;

fn confirmed_report() -> Report {
    let arguments = [
        "claim",
        "/private/node",
        "11111111111111111111111111111111",
        "22222222222222222222222222222222",
        "/private/task",
        "--trusted-local",
        "--sponsor",
        "33333333333333333333333333333333",
        "--expected-incarnation",
        "44444444444444444444444444444444",
        "--request-file",
        "/independent/original-request",
        "--expected-request",
        &"55".repeat(32),
        "--expected-run",
        &"66".repeat(32),
    ]
    .map(str::to_owned);
    let options = super::super::options::parse(&arguments).unwrap();
    let mut report = Report::new(&options);
    report.put(
        "persistence",
        object([
            ("status", text("confirmed")),
            ("envelope_id", text("retained-envelope")),
            ("receipt_id", text("retained-receipt")),
            ("write", text("applied")),
        ]),
    );
    report.put(
        "journal_position",
        position(NativeTaskPosition {
            entries: 1,
            bytes: 512,
            digest: [7; 32],
        }),
    );
    report.put(
        "request",
        object([
            ("request_id", text("55".repeat(32))),
            ("expected_run", text("66".repeat(32))),
            ("file", text("/independent/original-request")),
        ]),
    );
    report.put(
        "snapshot",
        object([
            ("phase", text("in_progress")),
            ("lease_expiry", number(100)),
        ]),
    );
    report.put(
        "activation",
        object([
            ("activation_id", text("observed-before-drain")),
            ("receipt_only", Value::Bool(true)),
        ]),
    );
    report.activation_expiry = Some(LogicalTime::new(100));
    report.finish("persisted", 0);
    report
}

#[test]
fn live_activation_before_expiry_survives_final_settlement_without_changing_facts() {
    let mut report = confirmed_report();
    let before = report.body.encode(65536).unwrap();
    report.settle_activation(LogicalTime::new(99), true);
    assert_eq!(report.body.encode(65536).unwrap(), before);
    assert_eq!(report.exit, 0);
    assert_eq!(report.activation_expiry, Some(LogicalTime::new(100)));
}

#[test]
fn drain_expiry_cancellation_or_cleanup_failure_withholds_activation_but_keeps_confirmed_lease() {
    for (now, live, cleanup_failed) in [
        (100, true, false),
        (101, true, false),
        (99, false, false),
        (99, true, true),
    ] {
        let mut report = confirmed_report();
        if cleanup_failed {
            report.put("node_cleanup_error", text("injected drain refusal"));
            report.put("complete", Value::Bool(false));
            report.exit = 2;
        }
        let before = report.body.object().unwrap().clone();
        report.settle_activation(LogicalTime::new(now), live);
        let encoded = report.body.encode(65536).unwrap();
        let decoded = fgit_schema::json::parse(encoded.as_bytes()).unwrap();
        let fields = decoded.object().unwrap();
        assert_eq!(fields.get("activation"), Some(&Value::Null));
        assert_eq!(fields.get("complete"), Some(&Value::Bool(false)));
        assert_eq!(
            fields.get("status").and_then(Value::text),
            Some("persisted")
        );
        assert!(
            fields
                .get("activation_unavailable")
                .and_then(Value::text)
                .is_some()
        );
        assert_eq!(report.exit, 2);
        assert_eq!(report.activation_expiry, None);
        for key in [
            "persistence",
            "journal_position",
            "request",
            "snapshot",
            "publication_authorized",
            "agent_execution_started",
            "node_cleanup_error",
        ] {
            assert_eq!(fields.get(key), before.get(key), "retained {key}");
        }
        // Repeating settlement cannot accidentally reconstruct an activation.
        report.settle_activation(LogicalTime::new(101), true);
        assert_eq!(report.body.encode(65536).unwrap(), encoded);
    }
}

#[test]
fn final_settlement_does_not_replace_conflict_or_reconciliation_debt_with_success() {
    for (status, exit) in [("conflict", 3), ("needs_reconciliation", 4)] {
        let mut report = confirmed_report();
        report.put("activation", Value::Null);
        report.activation_expiry = None;
        report.put(
            "persistence",
            object([
                ("status", text(status)),
                ("envelope_id", text("original-attempt")),
            ]),
        );
        report.finish(status, exit);
        let before = report.body.encode(65536).unwrap();
        report.settle_activation(LogicalTime::new(200), false);
        assert_eq!(report.body.encode(65536).unwrap(), before);
        assert_eq!(report.exit, exit);
        let prior = report.body.object().unwrap().clone();
        report.error("response cleanup failed after the task outcome was known");
        assert_eq!(
            report.exit, exit,
            "cleanup must retain the known outcome class"
        );
        let after = report.body.object().unwrap();
        for key in [
            "status",
            "persistence",
            "journal_position",
            "request",
            "snapshot",
        ] {
            assert_eq!(after.get(key), prior.get(key), "retained {key}");
        }
        assert_eq!(after.get("complete"), Some(&Value::Bool(false)));
        assert!(after.get("error").and_then(Value::text).is_some());
    }
}

#[test]
fn oversized_untrusted_text_is_omitted_without_erasing_bounded_persistence_and_pins() {
    let mut report = confirmed_report();
    report.settle_activation(LogicalTime::new(99), true);
    // JSON escaping expands this renderer stress input beyond the selected
    // response budget even though its in-memory string is much smaller.
    report.put(
        "untrusted_definition",
        object([
            ("name", text("untrusted task text")),
            ("acceptance", text("\u{0001}".repeat(12_000))),
        ]),
    );
    assert!(
        report.body.encode(65_536).is_err(),
        "exercise the actual overflow path"
    );
    let original = report.body.object().unwrap().clone();
    let encoded = report.encode(65_536).unwrap();
    assert!(encoded.len() <= 65_536);
    let decoded = fgit_schema::json::parse(encoded.as_bytes()).unwrap();
    let fields = decoded.object().unwrap();
    assert_eq!(fields.get("untrusted_definition"), Some(&Value::Null));
    assert!(original.get("activation").and_then(Value::object).is_some());
    assert_eq!(fields.get("activation"), Some(&Value::Null));
    assert_eq!(report.activation_expiry, None);
    assert_eq!(fields.get("complete"), Some(&Value::Bool(false)));
    assert!(
        fields
            .get("error")
            .and_then(Value::text)
            .unwrap()
            .contains("--max-output-bytes")
    );
    assert_eq!(report.exit, 2);
    for key in [
        "status",
        "persistence",
        "journal_position",
        "request",
        "snapshot",
    ] {
        assert_eq!(fields.get(key), original.get(key), "retained {key}");
    }
    assert_eq!(
        report.encode(65_536).unwrap(),
        encoded,
        "retry retains the same evidence"
    );
}
