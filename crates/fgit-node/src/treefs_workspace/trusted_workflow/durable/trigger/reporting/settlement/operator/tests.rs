use super::*;

const KEY: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

fn settlement(unfinished: Option<&str>) -> OperatorSettlement {
    OperatorSettlement {
        selected: 3,
        recorded: 1,
        unfinished: unfinished.map(str::to_owned),
    }
}

#[test]
fn a_record_reads_back_exactly_and_only_for_its_own_event() {
    let sources = vec![0xa5; MAX_BYTES];
    for reason in [
        None,
        Some("ci/a.yml: \"quoted\" \\ and\nline"),
        Some(&*"\u{1}".repeat(MAX_REASON)),
    ] {
        let original = settlement(reason);
        let record = original.to_record(KEY, &sources);
        assert!(record.len() <= MAX_RECORD, "{}", record.len());
        let (read, bytes) = OperatorSettlement::from_record(record.as_bytes(), KEY).unwrap();
        assert_eq!((read, bytes), (original, sources.clone()));
        assert!(OperatorSettlement::from_record(record.as_bytes(), &"0".repeat(64)).is_err());
    }
}

#[test]
fn a_record_that_claims_success_or_another_version_is_refused() {
    let record = settlement(None).to_record(KEY, &[1, 2, 3]);
    assert!(OperatorSettlement::from_record(record.as_bytes(), KEY).is_ok());
    for (from, to) in [
        ("\"succeeded\":false", "\"succeeded\":true"),
        ("\"succeeded\":false,", ""),
        ("\"schema_version\":1", "\"schema_version\":2"),
        (TYPE, "workflow_watch_settlement"),
        ("\"unfinished\":null", "\"unfinished\":7"),
        ("\"selected_workflows\":3", "\"selected_workflows\":-3"),
        ("010203", "01020"),
        ("010203", "01020G"),
    ] {
        let changed = record.replace(from, to);
        assert_ne!(changed, record, "{from}");
        assert!(
            OperatorSettlement::from_record(changed.as_bytes(), KEY).is_err(),
            "{to}"
        );
    }
    assert!(OperatorSettlement::from_record(&record.as_bytes()[..record.len() - 1], KEY).is_err());
}
