use super::*;
use fgit_types::GitHashAlgorithm;

fn arguments(format: GitHashAlgorithm, landing: bool) -> Vec<String> {
    let mut input = if landing {
        landing_args()
    } else {
        queue_args()
    };
    for flag in ["--merge-author", "--merge-message"] {
        let at = input.iter().position(|value| value == flag).unwrap();
        input.drain(at..at + 2);
    }
    input.extend([
        "--object-format".into(),
        format.as_str().into(),
        "--merge-method".into(),
        "rebase".into(),
        "--merge-upstream".into(),
        "ab".repeat(format.digest_len()),
        "--merge-empty".into(),
        "stop".into(),
    ]);
    input
}

#[test]
fn foreground_rebase_requires_only_its_explicit_replay_metadata() {
    for format in [GitHashAlgorithm::Sha1, GitHashAlgorithm::Sha256] {
        for landing in [false, true] {
            let parsed = options(&arguments(format, landing)).unwrap();
            assert_eq!(parsed.merge_queue, Some(7));
            assert!(parsed.pull_request.is_none());
            assert_eq!(parsed.publisher.is_some(), landing);
            assert_eq!(parsed.landing_principal.is_some(), landing);
            assert!(parsed.queue_refresh_principal.is_none());
            assert_eq!(parsed.execution.format, format);
            let merge = parsed.merge_candidate.unwrap();
            assert!(merge.is_rebase());
            assert!(merge.metadata().is_none());
            assert!(merge.style().is_none());
            assert_eq!(merge.reference.as_bytes(), b"refs/heads/ci/pr-7");
            if let Some(lander) = parsed.landing_principal {
                assert_ne!(merge.principal, lander);
                assert_ne!(parsed.publisher.unwrap(), lander);
            }
        }
    }
}

#[test]
fn foreground_rebase_can_refresh_next_head_under_separate_authority() {
    let mut input = arguments(GitHashAlgorithm::Sha256, true);
    input.extend([
        "--refresh-queue-head".into(),
        "--refresh-principal".into(),
        "77".repeat(16),
        "--continuous".into(),
        "--stop-file".into(),
        "/private/rebase.stop".into(),
    ]);
    let parsed = options(&input).unwrap();
    assert_eq!(
        parsed.stop_file,
        Some(PathBuf::from("/private/rebase.stop"))
    );
    assert!(parsed.merge_candidate.unwrap().is_rebase());
    assert_eq!(
        parsed.queue_refresh_principal,
        Some(fgit_types::PrincipalId::from_bytes([0x77; 16]))
    );
    assert_ne!(parsed.queue_refresh_principal, parsed.landing_principal);
}

#[test]
fn foreground_rebase_refuses_wrong_scope_format_and_incomplete_configuration() {
    let original = arguments(GitHashAlgorithm::Sha256, false);
    for flag in [
        "--merge-upstream",
        "--merge-empty",
        "--merge-committer",
        "--merge-timestamp",
        "--merge-principal",
        "--expected-incarnation",
    ] {
        let mut missing = original.clone();
        let at = missing.iter().position(|value| value == flag).unwrap();
        missing.drain(at..at + 2);
        assert!(options(&missing).is_err(), "missing {flag}");
    }
    let mut wrong_scope = original.clone();
    let at = wrong_scope
        .iter()
        .position(|value| value == "--merge-queue")
        .unwrap();
    wrong_scope[at] = "--pull-request".into();
    assert!(options(&wrong_scope).is_err());
    let mut wrong_format = original.clone();
    let at = wrong_format
        .iter()
        .position(|value| value == "--merge-upstream")
        .unwrap();
    wrong_format[at + 1] = "ab".repeat(20);
    assert!(options(&wrong_format).is_err());
    for suffix in [
        vec!["--merge-author", "Author <author@example.test>"],
        vec!["--merge-message", "Override source messages"],
        vec!["--merge-profile", "builtin-attributes-v1"],
        vec!["--ordered-branch-updates"],
    ] {
        let input = [
            original.clone(),
            suffix.into_iter().map(str::to_owned).collect(),
        ]
        .concat();
        assert!(options(&input).is_err());
    }
}
