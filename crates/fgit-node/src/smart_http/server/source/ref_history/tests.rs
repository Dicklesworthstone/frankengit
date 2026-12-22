use super::*;
use fgit_wire::smart_http::head;

#[path = "../../../../../tests/ref_history/support.rs"]
mod native;

fn command(form: &str) -> Result<Command, ApiError> {
    Request {
        repository_route: "/repo.git",
    }
    .command(form.as_bytes(), GitHashAlgorithm::Sha256)
}

#[test]
fn safety_history_route_is_an_ordinary_repository_read_without_a_sponsored_operation() {
    let raw = b"POST /repo.git/api/v1/source/ref-history HTTP/1.1\r\nHost: local\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: 1\r\n\r\n";
    let envelope = head::parse(raw, HttpLimits::default()).unwrap().unwrap();
    let request = super::super::Request::parse(&envelope).unwrap();
    assert!(!request.is_mutation());
    assert!(request.requires_repository_read());
    assert!(!request.requires_history_read());
    assert_eq!(request.agent_operation(), None);
    for (method, suffix, framing, media) in [
        (
            "GET",
            "",
            "Content-Length: 1\r\n",
            "application/x-www-form-urlencoded",
        ),
        (
            "POST",
            "?limit=1",
            "Content-Length: 1\r\n",
            "application/x-www-form-urlencoded",
        ),
        ("POST", "", "", "application/x-www-form-urlencoded"),
        ("POST", "", "Content-Length: 1\r\n", "application/json"),
        (
            "POST",
            "",
            "Content-Length: 1\r\nGit-Protocol: version=2\r\n",
            "application/x-www-form-urlencoded",
        ),
    ] {
        let raw = format!(
            "{method} /repo.git/api/v1/source/ref-history{suffix} HTTP/1.1\r\nHost: local\r\nContent-Type: {media}\r\n{framing}\r\n"
        );
        let envelope = head::parse(raw.as_bytes(), HttpLimits::default())
            .unwrap()
            .unwrap();
        assert!(Request::parse(&envelope).is_err());
    }
}

#[test]
fn exact_refs_and_full_width_cursors_do_not_require_a_live_tip() {
    let selected = command("ref_hex=726566732f68656164732f7261772dff").unwrap();
    assert_eq!(selected.reference.as_bytes(), b"refs/heads/raw-\xff");
    assert_eq!(selected.query.limit, 50);
    assert_eq!(selected.query.limits, RefHistoryLimits::default());
    assert_eq!(
        command("ref=refs/heads/topic")
            .unwrap()
            .reference
            .as_bytes(),
        b"refs/heads/topic"
    );
    let form = format!(
        "ref=refs/heads/topic&before_decision={}&expected_head=alg:1:{}&limit=1",
        u64::MAX,
        "ab".repeat(32),
    );
    assert_eq!(
        command(&form).unwrap().query.before_decision.unwrap().get(),
        u64::MAX
    );
    for extra in [
        "&ref_hex=726566732f68656164732f746f706963",
        "&ref=refs/heads/topic",
        "&principal=admin",
        "&expected_ref_tip=00",
        "&at_commit=00",
        "&idempotency_key=key",
        "&force=true",
        "&limit=0",
        "&limit=101",
        "&max_history_edges=0",
        "&max_history_edges=4097",
        "&max_decisions=65537",
        "&max_ref_state_bytes=67108865",
        "&before_decision=1",
        "&before_decision=0",
        "&object_format=sha1",
    ] {
        assert!(
            command(&format!("ref=refs/heads/topic{extra}")).is_err(),
            "{extra}"
        );
    }
    for reference in ["HEAD", "refs/heads/topic@{1}", "refs/heads/*", "../secret"] {
        assert!(command(&format!("ref={reference}")).is_err(), "{reference}");
    }
    for cursor in ["00", "01", "-1", "18446744073709551616", "1.0", "+1"] {
        assert!(
            command(&format!(
                "ref=refs/heads/topic&before_decision={cursor}&expected_head=alg:1:{}",
                "ab".repeat(32),
            ))
            .is_err(),
            "{cursor}"
        );
    }
}

#[test]
fn native_history_failures_never_masquerade_as_empty_successes() {
    assert_eq!(
        read_error(RefHistoryRefusal::SnapshotChanged).status,
        Status::Conflict
    );
    assert_eq!(
        read_error(RefHistoryRefusal::Cancelled).status,
        Status::Timeout
    );
    assert_eq!(
        read_error(RefHistoryRefusal::BoundExceeded(
            crate::ref_history::RefHistoryBound::Decisions
        ))
        .status,
        Status::TooLarge,
    );
    assert_eq!(
        read_error(RefHistoryRefusal::InconsistentHistory("fixture")).code,
        "ref_history_unavailable",
    );
}

#[test]
fn complete_http_rendering_preserves_wide_positions_and_refuses_small_or_cancelled_output() {
    use fgit_types::{HeadGeneration, RepositorySequence, RootLayoutVersion};
    let root = native::Scratch::new();
    let (node, _, _, _) = native::fixture_with_layout(
        &root,
        GitHashAlgorithm::Sha256,
        RootLayoutVersion::LegacyWholeBody,
    );
    let command = command("ref=refs/heads/main").unwrap();
    let mut page = native::read(&node, &command.reference, command.query).unwrap();
    assert!(!page.entries.is_empty());
    // Synthetic serialization boundary, not a claim of a native wide-history run.
    let wide = (1_u64 << 53) + 1;
    page.source_generation = HeadGeneration::try_new(wide).unwrap();
    page.entries[0].decision_sequence = DecisionSequence::try_new(u64::MAX).unwrap();
    page.entries[0].repository_sequence = RepositorySequence::try_new(wide).unwrap();
    let body = render(&node, &command, &page, MAX_REPLY_BYTES, &mut || true).unwrap();
    assert!(body.contains(&format!("\"source_generation\":\"{wide}\"")));
    assert!(body.contains(&format!("\"decision_sequence\":\"{}\"", u64::MAX)));
    assert!(body.contains(&format!("\"repository_sequence\":\"{wide}\"")));
    assert_eq!(
        render(&node, &command, &page, 1, &mut || true)
            .unwrap_err()
            .status,
        Status::TooLarge
    );
    assert_eq!(
        render(&node, &command, &page, MAX_REPLY_BYTES, &mut || false)
            .unwrap_err()
            .status,
        Status::Timeout
    );
    page.reference = RefName::try_new(b"refs/heads/another").unwrap();
    assert_eq!(
        render(&node, &command, &page, MAX_REPLY_BYTES, &mut || true)
            .unwrap_err()
            .status,
        Status::Unavailable
    );
    node.shutdown().unwrap();
}
