//! Tag commands that another transaction overtakes (frankengit-2i710). They
//! use the shared receive, which checks the same request again at the newer
//! head instead of storing a refusal for the lost race.

use super::*;
use crate::smart_http::overtaken_push::hide;
use crate::tests::rival_publication::{Rival, meet, meet_before_checks, waiting};
use fgit_types::RefusalCode;

const FORMATS: [GitHashAlgorithm; 2] = [GitHashAlgorithm::Sha1, GitHashAlgorithm::Sha256];

fn light(reference: &str, target: GitOid) -> TagCommand {
    TagCommand::Lightweight {
        name: name(reference.as_bytes()),
        target,
    }
}

fn delete(reference: &str, expected: GitOid) -> TagCommand {
    TagCommand::Delete {
        name: name(reference.as_bytes()),
        expected,
    }
}

/// Another writer's tag command, committed between two of our steps.
fn rival(command: TagCommand, key: &'static str) -> Rival {
    Box::new(move |node| {
        Box::pin(async move {
            committed(
                node.admit_tag_durable_in(
                    &node.request_context(),
                    &session(key.as_bytes()),
                    &command,
                    AdmissionLimits::default(),
                )
                .await,
            );
        })
    })
}

fn decisions(f: &Fixture) -> u64 {
    f.snapshot()
        .basis()
        .body()
        .latest_decision_sequence
        .map_or(0, |sequence| sequence.get())
}

fn tag(f: &Fixture, reference: &str) -> Option<GitOid> {
    f.snapshot()
        .snapshot()
        .refs
        .get(&name(reference.as_bytes()))
        .copied()
}

fn code(result: &AdmissionResult) -> RefusalCode {
    let DecisionOutcome::Refused { code, .. } = result.commands[0].terminal.outcome else {
        panic!("expected a stored refusal: {result:?}");
    };
    code
}

#[test]
fn a_tag_command_that_lost_the_head_is_checked_again_and_decided_once() {
    for format in FORMATS {
        let f = Fixture::new(format);
        let signed = annotated(b"refs/tags/signed", f.commit, GitObjectKind::Commit);
        let object = signed.prepare(format).unwrap().object.unwrap().id;
        // A lightweight tag brings no object, an annotated one brings its own.
        let commands = [
            (
                light("refs/tags/light", f.commit),
                Some(f.commit),
                ["light", "l1", "l2"],
            ),
            (signed, Some(object), ["signed", "s1", "s2"]),
            (
                delete("refs/tags/signed", object),
                None,
                ["delete", "d1", "d2"],
            ),
        ];
        for (command, tip, [key, first, second]) in commands {
            let before = decisions(&f);
            meet(vec![
                rival(light("refs/tags/rival", f.tree), first),
                rival(delete("refs/tags/rival", f.tree), second),
            ]);
            let result = committed(f.apply(&command, key.as_bytes()));
            assert_eq!(waiting(), 0, "{key}: the third round decides");
            assert_eq!(decisions(&f), before + 3, "{key}: two rivals and one");
            assert_eq!(
                f.snapshot()
                    .snapshot()
                    .refs
                    .get(command.reference())
                    .copied(),
                tip
            );
            // The same key finds that decision and adds none.
            assert_eq!(f.apply(&command, key.as_bytes()).unwrap(), result);
            assert_eq!(decisions(&f), before + 3);
        }
    }
}

#[test]
fn a_rival_that_makes_the_tag_command_impossible_is_named_as_the_reason() {
    for format in FORMATS {
        let f = Fixture::new(format);
        let ours = light("refs/tags/v1", f.commit);
        meet(vec![rival(light("refs/tags/v1", f.blob), "taken")]);
        let taken = f.apply(&ours, b"create").unwrap();
        assert_eq!(waiting(), 0);
        assert_eq!(code(&taken), RefusalCode::ExpectedOldRefMismatch);
        assert_eq!(f.apply(&ours, b"create").unwrap(), taken);
        assert_eq!(tag(&f, "refs/tags/v1"), Some(f.blob));

        let gone = delete("refs/tags/v1", f.blob);
        meet(vec![rival(gone.clone(), "gone")]);
        let late = f.apply(&gone, b"late").unwrap();
        assert_eq!(code(&late), RefusalCode::ExpectedOldRefMismatch);
        assert_eq!(f.apply(&gone, b"late").unwrap(), late);
    }
}

#[test]
fn a_tag_hidden_in_between_is_answered_like_a_hidden_tag() {
    for format in FORMATS {
        let f = Fixture::new(format);
        let secret = light("refs/tags/secret", f.commit);
        let before = decisions(&f);
        meet(vec![hide("hide".into(), "refs/tags/secret".into())]);
        let raced = f.apply(&secret, b"raced").unwrap_err();
        assert_eq!(waiting(), 0);
        let alone = f.apply(&secret, b"alone").unwrap_err();
        assert!(
            matches!(raced, NodeWorkspaceRefusal::RefUnavailable),
            "{raced:?}"
        );
        assert!(
            matches!(alone, NodeWorkspaceRefusal::RefUnavailable),
            "{alone:?}"
        );
        assert_eq!(decisions(&f), before + 1, "only the policy is decided");
        // A neighbour that the policy does not name is permitted.
        committed(f.apply(&light("refs/tags/open", f.commit), b"open"));
    }
}

#[test]
fn a_tag_command_decided_during_its_own_checks_gets_that_decision() {
    for format in FORMATS {
        let f = Fixture::new(format);
        let command = light("refs/tags/secret", f.commit);
        let same = command.clone();
        // The client sends the request twice. The first copy commits, and then
        // the owner hides the tag, so the checks of the second would refuse.
        meet_before_checks(Box::new(move |node| {
            Box::pin(async move {
                rival(same, "twice")(node).await;
                hide("hide".into(), "refs/tags/secret".into())(node).await;
            })
        }));
        let before = decisions(&f);
        let answered = committed(f.apply(&command, b"twice"));
        assert_eq!(decisions(&f), before + 2, "the first copy, the policy");
        assert_eq!(f.apply(&command, b"twice").unwrap(), answered);
        // Under another key it is a new request, and the tag is hidden.
        assert!(matches!(
            f.apply(&command, b"once"),
            Err(NodeWorkspaceRefusal::RefUnavailable)
        ));
    }
}

#[test]
fn a_tag_command_overtaken_in_every_round_stays_undecided_and_its_key_usable() {
    for format in FORMATS {
        let f = Fixture::new(format);
        let before = decisions(&f);
        let ours = annotated(b"refs/tags/ours", f.commit, GitObjectKind::Commit);
        meet(vec![
            rival(light("refs/tags/rival", f.tree), "first"),
            rival(delete("refs/tags/rival", f.tree), "second"),
            rival(light("refs/tags/rival", f.tree), "third"),
        ]);
        let overtaken = f
            .node()
            .runtime()
            .block_on(f.node().admit_tag_durable_in(
                &f.node().request_context(),
                &session(b"ours"),
                &ours,
                AdmissionLimits {
                    max_cas_replans: 3,
                    ..AdmissionLimits::default()
                },
            ))
            .unwrap_err();
        assert!(overtaken.is_overtaken(), "{overtaken}");
        assert!(overtaken.to_string().contains("nothing was decided"));
        assert_eq!(waiting(), 0);
        assert_eq!(decisions(&f), before + 3, "the three rivals only");
        assert_eq!(tag(&f, "refs/tags/ours"), None);

        committed(f.apply(&ours, b"ours"));
        assert_eq!(decisions(&f), before + 4);
    }
}
