use super::*;
use fgit_admission::merge::native::NativeMergeMethod;

fn arguments(format: GitHashAlgorithm, landing: bool) -> Vec<String> {
    let mut input = if landing {
        landing_arguments()
    } else {
        queue_arguments()
    };
    for flag in ["--workflow-merge-author", "--workflow-merge-message"] {
        let at = input.iter().position(|value| value == flag).unwrap();
        input.drain(at..at + 2);
    }
    let at = input
        .iter()
        .position(|value| value == "--workflow-format")
        .unwrap();
    input[at + 1] = format.as_str().into();
    input.extend([
        "--workflow-merge-method".into(),
        "rebase".into(),
        "--workflow-merge-upstream".into(),
        "ab".repeat(format.digest_len()),
        "--workflow-merge-empty".into(),
        "stop".into(),
    ]);
    input
}

#[test]
fn owned_rebase_controller_retains_queue_scope_and_separate_publication_roles() {
    for format in [GitHashAlgorithm::Sha1, GitHashAlgorithm::Sha256] {
        for landing in [false, true] {
            let options = parse_server(&arguments(format, landing)).unwrap();
            assert!(
                !options.services.receive()
                    && !options.services.pulls()
                    && !options.services.queues()
                    && !options.services.queue_landings()
            );
            let service = options.workflow_service.unwrap();
            assert_eq!(service.merge_queue(), Some(7));
            assert!(service.pull_request().is_none() && service.pull_requests().is_none());
            assert_eq!(service.publisher().is_some(), landing);
            assert_eq!(service.landing_principal().is_some(), landing);
            let candidate = service.merge_candidate().unwrap();
            assert_eq!(candidate.method(), NativeMergeMethod::Rebase);
            assert!(candidate.metadata().is_none() && candidate.style().is_none());
            let replay = candidate.rebase().unwrap();
            assert_eq!(replay.upstream.algorithm(), format);
            assert_eq!(replay.committer.timestamp, 1_700_000_000);
            assert_eq!(
                replay.empty_policy,
                fgit_forge::preparation::rebase::EmptyCommitPolicy::Stop
            );
            if let Some(lander) = service.landing_principal() {
                assert_ne!(lander, candidate.principal());
                assert_ne!(Some(lander), service.publisher());
            }
            assert!(service.validate().is_ok());
        }
    }
}

#[test]
fn owned_rebase_controller_refuses_mixed_hashes_fixed_prs_and_collections() {
    let original = arguments(GitHashAlgorithm::Sha256, false);
    let mut invalid = original.clone();
    let at = invalid
        .iter()
        .position(|value| value == "--workflow-merge-upstream")
        .unwrap();
    invalid[at + 1] = "ab".repeat(20);
    assert!(parse_server(&invalid).is_err());
    let mut fixed_pr = original.clone();
    let at = fixed_pr
        .iter()
        .position(|value| value == "--workflow-merge-queue")
        .unwrap();
    fixed_pr[at] = "--workflow-pull-request".into();
    assert!(parse_server(&fixed_pr).is_err());
    let mut collection = original.clone();
    let at = collection
        .iter()
        .position(|value| value == "--workflow-merge-queue")
        .unwrap();
    collection.drain(at..at + 2);
    collection.push("--workflow-pull-requests".into());
    let at = collection
        .iter()
        .position(|value| value == "--workflow-merge-candidate-ref")
        .unwrap();
    collection[at] = "--workflow-merge-candidate-ref-prefix".into();
    assert!(parse_server(&collection).is_err());
    for flag in [
        "--workflow-merge-upstream",
        "--workflow-merge-empty",
        "--workflow-merge-committer",
        "--workflow-merge-timestamp",
        "--expected-incarnation",
    ] {
        let mut missing = original.clone();
        let at = missing.iter().position(|value| value == flag).unwrap();
        missing.drain(at..at + 2);
        assert!(parse_server(&missing).is_err(), "missing {flag}");
    }
    for (flag, value) in [
        ("--workflow-merge-author", "Author <author@example.test>"),
        ("--workflow-merge-message", "Override original message"),
        ("--workflow-merge-profile", "recursive-path-merge-v1"),
    ] {
        let input = [original.clone(), vec![flag.into(), value.into()]].concat();
        assert!(parse_server(&input).is_err(), "{flag}");
    }
}
