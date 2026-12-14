use super::*;
use fgit_node::ref_history::RefHistoryEntry;
use fgit_types::{
    CANONICAL_CODEC_VERSION, DigestAlgorithmId, DigestBytes, GitOid, HeadGeneration,
    RepositoryAuthorityHeadId, RepositoryCommitId, RepositoryIncarnationId, RepositorySequence,
    TxId,
};

fn args() -> Vec<String> {
    vec![
        "unopened".into(),
        "01".repeat(16),
        "02".repeat(16),
        "--trusted-local".into(),
        "--ref".into(),
        "refs/heads/main".into(),
    ]
}

fn head() -> RepositoryAuthorityHeadId {
    RepositoryAuthorityHeadId::from_digest(
        DigestAlgorithmId::try_new(2).unwrap(),
        CANONICAL_CODEC_VERSION,
        DigestBytes::try_new(&[7; 32]).unwrap(),
    )
}

#[test]
fn exact_raw_refs_and_head_bound_decision_cursors_are_accepted_before_open() {
    let default = parse(&args()).unwrap();
    assert_eq!(
        default.format, None,
        "stored native format is resolved when omitted"
    );
    assert_eq!(default.query, RefHistoryQuery::default());
    let raw = b"refs/heads/non-utf8-\xff";
    let mut values = args();
    values[4] = "--ref-hex".into();
    values[5] = hex(raw);
    values.extend([
        "--object-format".into(),
        "sha256".into(),
        "--before-decision".into(),
        "17".into(),
        "--expected-head".into(),
        head_token(head()),
        "--limit".into(),
        "3".into(),
        "--max-history-edges".into(),
        "23".into(),
    ]);
    let options = parse(&values).unwrap();
    assert_eq!(options.reference.as_bytes(), raw);
    assert_eq!(options.format, Some(GitHashAlgorithm::Sha256));
    assert_eq!(options.query.before_decision.unwrap().get(), 17);
    assert_eq!(options.query.expected_head, Some(head()));
    assert_eq!(options.query.limit, 3);
    assert_eq!(options.query.limits.history_edges, 23);
}

#[test]
fn untrusted_ambiguous_mutating_and_unbounded_requests_refuse_before_open() {
    let mut untrusted = args();
    untrusted.remove(3);
    assert!(parse(&untrusted).is_err());
    for reference in ["HEAD", "main", "refs/heads/main@{1}", "refs/heads/main~1"] {
        let mut invalid = args();
        invalid[5] = reference.into();
        assert!(parse(&invalid).is_err(), "{reference}");
    }
    for (flag, value) in [
        ("--ref-hex", "726566732f68656164732f6d61696e"),
        ("--ref", "refs/heads/duplicate"),
        ("--before-decision", "1"),
        ("--limit", "0"),
        ("--limit", "101"),
        ("--limit", "01"),
        ("--limit", "-1"),
        ("--max-history-edges", "4097"),
        ("--max-decisions", "65537"),
        ("--max-ref-state-bytes", "67108865"),
        ("--object-format", "sha512"),
        ("--delete", "1"),
        ("--expire", "now"),
        ("--all", "true"),
        ("--expected-head", "00"),
    ] {
        let mut invalid = args();
        invalid.extend([flag.into(), value.into()]);
        assert!(parse(&invalid).is_err(), "{flag}={value}");
    }
    let mut duplicate_trust = args();
    duplicate_trust.push("--trusted-local".into());
    assert!(parse(&duplicate_trust).is_err());
    let mut bad_hex = args();
    bad_hex[4] = "--ref-hex".into();
    for value in ["", "AABB", "abc", "00"] {
        bad_hex[5] = value.into();
        assert!(parse(&bad_hex).is_err());
    }
    let mut overflow = args();
    overflow.extend([
        "--before-decision".into(),
        "18446744073709551616".into(),
        "--expected-head".into(),
        head_token(head()),
    ]);
    assert!(parse(&overflow).is_err());
}

#[test]
fn receipt_preserves_null_transitions_positions_raw_names_and_resume_semantics() {
    let algorithm = DigestAlgorithmId::try_new(2).unwrap();
    let digest = DigestBytes::try_new(&[9; 32]).unwrap();
    let oid = GitOid::from_hex(GitHashAlgorithm::Sha256, &"34".repeat(32)).unwrap();
    let mut page = RefHistoryPage {
        source_head: head(),
        source_generation: HeadGeneration::try_new(3).unwrap(),
        repository_id: RepositoryId::from_bytes([2; 16]),
        repository_incarnation_id: RepositoryIncarnationId::from_bytes([3; 16]),
        object_format: GitHashAlgorithm::Sha256,
        reference: RefName::try_new(b"refs/heads/\xff").unwrap(),
        entries: vec![RefHistoryEntry {
            decision_sequence: DecisionSequence::try_new(8).unwrap(),
            repository_sequence: RepositorySequence::try_new(6).unwrap(),
            repository_commit_id: RepositoryCommitId::from_digest(
                algorithm,
                CANONICAL_CODEC_VERSION,
                digest,
            ),
            tx_id: TxId::from_digest(algorithm, CANONICAL_CODEC_VERSION, digest),
            old: Some(oid),
            new: None,
        }],
        next_before_decision: Some(DecisionSequence::try_new(8).unwrap()),
        history_complete: false,
    };
    let tenant = TenantId::from_bytes([1; 16]);
    let line = receipt(tenant, &page);
    assert_eq!(receipt(tenant, &page), line);
    assert!(line.contains("\"type\":\"reference_history_page\""));
    assert!(line.contains("\"reference_hex\":\"726566732f68656164732fff\""));
    assert!(line.contains("\"decision_sequence\":8,\"repository_sequence\":6"));
    assert!(line.contains(&format!("\"old\":\"{oid}\",\"new\":null")));
    assert!(line.contains(&format!(
        "\"snapshot_token\":{}",
        quote(&head_token(head()))
    )));
    assert!(
        line.ends_with(
            "\"next_before_decision\":8,\"history_complete\":false,\"node_closed\":true}"
        )
    );
    assert!(
        !line.contains("\"has_more\""),
        "unexamined history is not a promise of another match"
    );
    page.entries.clear();
    page.next_before_decision = None;
    page.history_complete = true;
    let end = receipt(tenant, &page);
    assert!(end.contains("\"entries\":[],\"next_before_decision\":null,\"history_complete\":true"));
}

#[test]
fn output_failure_is_not_a_successful_receipt() {
    struct Broken;
    impl Write for Broken {
        fn write(&mut self, _: &[u8]) -> std::io::Result<usize> {
            Err(std::io::ErrorKind::BrokenPipe.into())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }
    assert!(
        write(&mut Broken, "{}")
            .unwrap_err()
            .contains("output incomplete")
    );
}
