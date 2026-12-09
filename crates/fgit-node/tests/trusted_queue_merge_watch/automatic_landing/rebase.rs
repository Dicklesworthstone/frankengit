//! Real native replay, candidate CI, canonical checks and atomic queue landing.
use super::*;
use fgit_forge::preparation::rebase::{EmptyCommitPolicy, RebaseCommitter, RebasePreparation};
use fgit_forge::preparation::replay::ReplayProfile;
use fgit_schema::json::{self, Value};
use fgit_types::cell::{CellState, CellTransitionCause};

#[path = "rebase/preparation.rs"]
mod preparation;
#[path = "rebase/recovery.rs"]
mod recovery;

fn replay(f: &Fixture) -> PullRequestMergeWatchConfig {
    replay_with(f.base, ReplayProfile::PathMergeV1, EmptyCommitPolicy::Stop)
}
fn replay_with(
    upstream: GitOid,
    profile: ReplayProfile,
    empty: EmptyCommitPolicy,
) -> PullRequestMergeWatchConfig {
    PullRequestMergeWatchConfig::try_new_rebase(
        ci_ref(),
        OWNER,
        upstream,
        RebaseCommitter {
            identity: "Queue rebaser <rebase@example.test>".into(),
            timestamp: 1700000042,
        },
        profile,
        empty,
    )
    .unwrap()
}
fn field<'a>(value: &'a Value, name: &str) -> &'a Value {
    value.object().unwrap().get(name).unwrap()
}
fn text_field<'a>(value: &'a Value, name: &str) -> &'a str {
    field(value, name).text().unwrap()
}
fn commit_body(f: &Fixture, id: GitOid) -> String {
    String::from_utf8(f.node().read_git_object(id).unwrap().payload().to_vec()).unwrap()
}
fn header<'a>(body: &'a str, name: &str) -> &'a str {
    body.split_once("\n\n")
        .unwrap()
        .0
        .lines()
        .find_map(|line| line.strip_prefix(name))
        .unwrap()
}
fn parent(format: GitHashAlgorithm, body: &str) -> GitOid {
    let headers = body.split_once("\n\n").unwrap().0;
    assert_eq!(
        headers
            .lines()
            .filter(|line| line.starts_with("parent "))
            .count(),
        1
    );
    GitOid::from_hex(format, header(body, "parent ")).unwrap()
}

/// Compare actual identity-verified native bodies with every original commit;
/// retained inspection metadata must describe those same parent/tree/body bytes.
fn assert_series(f: &Fixture, source: GitOid, candidate: GitOid, count: usize) {
    let format = source.algorithm();
    let mut rewritten = candidate;
    let mut original = source;
    let mut actual = Vec::new();
    while original != f.base {
        assert!(actual.len() < 256);
        let before = commit_body(f, original);
        let after = commit_body(f, rewritten);
        assert_eq!(header(&after, "author "), header(&before, "author "));
        assert_eq!(
            after.split_once("\n\n").unwrap().1,
            before.split_once("\n\n").unwrap().1
        );
        assert_eq!(
            header(&after, "committer "),
            "Queue rebaser <rebase@example.test> 1700000042 +0000"
        );
        let next = parent(format, &after);
        actual.push((
            rewritten,
            next,
            header(&after, "tree ").to_owned(),
            sha256_digest(after.as_bytes()),
        ));
        rewritten = next;
        original = parent(format, &before);
    }
    assert_eq!(actual.len(), count);
    assert_eq!(rewritten, f.target);
    actual.reverse();
    let events = event_directories(f);
    let event = events
        .iter()
        .find_map(|path| {
            let bytes = fs::read(path.join("event.json")).unwrap();
            let value = json::parse(&bytes).unwrap();
            (text_field(field(&value, "merge_candidate"), "commit") == candidate.to_string())
                .then_some(value)
        })
        .unwrap();
    let selected = field(&event, "merge_candidate");
    assert_eq!(text_field(selected, "method"), "rebase");
    assert_eq!(text_field(selected, "upstream"), f.base.to_string());
    assert!(!selected.object().unwrap().contains_key("author_hex"));
    assert!(!selected.object().unwrap().contains_key("message_hex"));
    let Value::Array(series) = field(selected, "series") else {
        panic!("missing native series")
    };
    assert_eq!(series.len(), count);
    for (observed, (id, parent, tree, body_digest)) in series.iter().zip(&actual) {
        assert_eq!(text_field(observed, "commit"), id.to_string());
        assert_eq!(text_field(observed, "parent"), parent.to_string());
        assert_eq!(text_field(observed, "tree"), tree);
        assert_eq!(hex32(text_field(observed, "body_sha256")), *body_digest);
    }
    assert_eq!(
        field(selected, "parents"),
        &Value::Array(vec![Value::String(actual.last().unwrap().1.to_string())])
    );
}

#[test]
fn inspected_linear_candidate_executes_checks_and_lands_one_atomic_record_in_both_hash_formats() {
    for format in [GitHashAlgorithm::Sha1, GitHashAlgorithm::Sha256] {
        for profile in [ReplayProfile::PathMergeV1, ReplayProfile::ExactRenamesV1] {
            let (mut f, second) = queued_fixture(format, false, false);
            let merge = replay_with(f.base, profile, EmptyCommitPolicy::Stop);
            let initial = poll(&f, &merge).unwrap();
            assert!(initial.contains("\"succeeded\":true"), "{initial}");
            require_candidate_check(&f, &initial);
            let observed = poll(&f, &merge).unwrap();
            assert!(observed.contains("\"succeeded\":true"), "{observed}");
            let tested = candidate(format, &observed);
            assert_series(&f, second, tested, 2);
            assert_ne!(tested, second);
            let before = position(&f);
            let waiting = automatic(&f, &merge, OWNER, |_| Ok(()));
            assert!(waiting.error.is_none(), "{waiting:?}");
            assert_eq!(
                (waiting.waiting, waiting.committed, waiting.refused),
                (1, 0, 0)
            );
            assert_eq!(position(&f), before);
            no_landing_attempts(&f);
            assert_eq!(publish_checks(&f, &merge), 2);
            let before = position(&f);
            let landed = automatic(&f, &merge, OWNER, |_| Ok(()));
            assert!(landed.error.is_none(), "{landed:?}");
            assert_eq!((landed.committed, landed.refused), (1, 0));
            assert_atomic_landing(&f, second, 2, tested, 2, before);
            assert_eq!(fs::read(f.root.join("executed")).unwrap(), b"xx");
            let final_position = position(&f);
            f.reopen();
            let retry = automatic(&f, &merge, OWNER, |_| Ok(()));
            assert!(retry.error.is_none(), "{retry:?}");
            assert_eq!((retry.previously_decided, retry.committed), (1, 0));
            assert_eq!(position(&f), final_position);
            assert!(
                poll(&f, &merge)
                    .unwrap()
                    .contains("\"state\":\"queue_head_stale\"")
            );
            assert_eq!(fs::read(f.root.join("executed")).unwrap(), b"xx");
        }
    }
}

#[test]
fn reordered_queue_cannot_land_the_former_rebase_candidate() {
    for format in [GitHashAlgorithm::Sha1, GitHashAlgorithm::Sha256] {
        let (f, second) = queued_fixture(format, false, false);
        let merge = replay(&f);
        let first = candidate(format, &poll(&f, &merge).unwrap());
        assert_eq!(publish_checks(&f, &merge), 1);
        change_queue(
            &f,
            2,
            QueueCommandAction::Reorder {
                order: vec![pull_number(1), pull_number(2)],
            },
            b"reorder-before-rebase-landing",
        );
        let before = position(&f);
        let waiting = automatic(&f, &merge, OWNER, |_| Ok(()));
        assert!(waiting.error.is_none(), "{waiting:?}");
        assert_eq!((waiting.committed, waiting.refused), (0, 0));
        assert!(waiting.waiting + waiting.stale > 0);
        assert_eq!(position(&f), before);
        assert_pr_refs(&f, second);
        no_landing_attempts(&f);
        let current = candidate(format, &poll(&f, &merge).unwrap());
        assert_ne!(first, current);
        assert_series(&f, f.source, current, 2);
        assert_eq!(publish_checks(&f, &merge), 1);
        let before = position(&f);
        let landed = automatic(&f, &merge, OWNER, |_| Ok(()));
        assert!(landed.error.is_none(), "{landed:?}");
        assert_eq!(landed.committed, 1);
        assert_atomic_landing(&f, second, 1, current, 3, before);
        assert_eq!(fs::read(f.root.join("executed")).unwrap(), b"xx");
    }
}

#[test]
fn failed_rebase_ci_and_unresolved_prior_execution_never_gain_landing_authority() {
    for format in [GitHashAlgorithm::Sha1, GitHashAlgorithm::Sha256] {
        let (mut f, second) = queued_fixture(format, false, false);
        let merge = replay(&f);
        fs::create_dir(f.root.join("executed")).unwrap();
        let observed = poll(&f, &merge).unwrap();
        assert!(observed.contains("\"succeeded\":false"), "{observed}");
        assert_eq!(publish_checks(&f, &merge), 1);
        let before = position(&f);
        let waiting = automatic(&f, &merge, OWNER, |_| Ok(()));
        assert!(waiting.error.is_none(), "{waiting:?}");
        assert_eq!((waiting.waiting, waiting.committed), (1, 0));
        assert_eq!(position(&f), before);
        no_landing_attempts(&f);
        fs::remove_dir(f.root.join("executed")).unwrap();
        f.reopen();
        assert!(
            poll(&f, &merge)
                .unwrap()
                .contains("\"state\":\"previously_settled\"")
        );
        assert_pr_refs(&f, second);
        assert!(!f.root.join("executed").exists());

        let (mut f, second) = queued_fixture(format, false, true);
        let merge = replay(&f);
        let event = match poll(&f, &merge) {
            Err(TrustedWorkflowFailure::Journal { directory, .. }) => directory,
            other => panic!("malformed workflow must retain original custody: {other:?}"),
        };
        let original = fs::read(event.join("event.json")).unwrap();
        change_queue(
            &f,
            2,
            QueueCommandAction::Reorder {
                order: vec![pull_number(1), pull_number(2)],
            },
            b"reorder-unresolved-rebase",
        );
        f.reopen();
        let before = position(&f);
        let blocked = automatic(&f, &merge, OWNER, |_| Ok(()));
        assert!(blocked.error.is_some(), "{blocked:?}");
        assert_eq!((blocked.committed, blocked.refused), (0, 0));
        assert!(
            poll(&f, &merge)
                .unwrap()
                .contains("\"state\":\"blocked_unresolved\"")
        );
        assert_eq!(position(&f), before);
        assert_eq!(fs::read(event.join("event.json")).unwrap(), original);
        assert_eq!(event_directories(&f).len(), 1);
        assert_pr_refs(&f, second);
        assert!(!f.root.join("executed").exists());
    }
}
