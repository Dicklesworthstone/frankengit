//! frankengit-ne1ht: another transaction is published between the checks of a
//! branch command and its publication. Losing that race is no reason to refuse.

use super::*;
use crate::tests::rival_publication::{Rival, meet, meet_before_checks, waiting};
use fgit_admission::merge::native::protection::HiddenRefPolicyCommand;
use fgit_codec::HiddenRefPolicyBody;
use fgit_types::{PolicyEpoch, RefusalCode};

const FORMATS: [GitHashAlgorithm; 2] = [GitHashAlgorithm::Sha1, GitHashAlgorithm::Sha256];
const TOPIC: &str = "refs/heads/topic";
const RIVAL: &str = "refs/heads/rival";

/// Four commits: `main` at the first, `refs/heads/side` at the last.
fn four_commits(scratch: &Scratch, format: GitHashAlgorithm) -> (OneNode, Vec<GitOid>) {
    history_fixture(scratch, format, 4, &[("main", 0), ("side", 3)])
}

fn advance(name: &str, old: GitOid, new: GitOid) -> RefCommand {
    RefCommand {
        name: reference(name),
        expected_old: ExpectedOld::Exactly(old),
        proposed_new: ProposedNew::Update(new),
        force: false,
    }
}

/// Another writer's branch command, published between two of our steps.
fn rival(command: RefCommand, key: &'static str) -> Rival {
    Box::new(move |node| {
        Box::pin(async move {
            let request = node.request_context();
            accepted(
                node.admit_branch_updates_durable_in(
                    &request,
                    &session(key),
                    &[command],
                    AdmissionLimits::default(),
                )
                .await,
            );
        })
    })
}

/// The owner hides `refs/heads/secret` and everything below it.
fn hide_secret(epoch: PolicyEpoch) -> Rival {
    Box::new(move |node| {
        Box::pin(async move {
            let (_, terminal) = node
                .admit_hidden_ref_policy_durable_in(
                    &node.request_context(),
                    &session("hide"),
                    &HiddenRefPolicyCommand {
                        expected_epoch: epoch,
                        policy: Some(HiddenRefPolicyBody {
                            rules: vec![b"refs/heads/secret".to_vec()],
                        }),
                    },
                    AdmissionLimits::default(),
                )
                .await
                .unwrap();
            assert!(matches!(
                terminal.outcome,
                DecisionOutcome::Committed { .. }
            ));
        })
    })
}

fn decisions(node: &OneNode) -> u64 {
    snapshot(node)
        .basis()
        .body()
        .latest_decision_sequence
        .map_or(0, |sequence| sequence.get())
}

fn code(result: &AdmissionResult) -> RefusalCode {
    let DecisionOutcome::Refused { code, .. } = result.commands[0].terminal.outcome else {
        panic!("expected a stored refusal: {result:?}");
    };
    code
}

#[test]
fn a_command_that_lost_the_head_is_checked_again_and_decided_once() {
    for format in FORMATS {
        let scratch = Scratch::new();
        let (node, commits) = four_commits(&scratch, format);
        accepted(apply(&node, &[create(TOPIC, commits[0])], "topic"));
        // A new tip and its removal change what every validation was based on.
        let commands = [
            (create("refs/heads/new", commits[1]), ["create", "c1", "c2"]),
            (
                advance(TOPIC, commits[0], commits[1]),
                ["update", "u1", "u2"],
            ),
            (delete(TOPIC, commits[1]), ["delete", "d1", "d2"]),
        ];
        for (command, [key, first, second]) in commands {
            let before = decisions(&node);
            meet(vec![
                rival(create(RIVAL, commits[2]), first),
                rival(delete(RIVAL, commits[2]), second),
            ]);
            let result = accepted(apply(&node, &[command.clone()], key));
            assert_eq!(waiting(), 0, "{key}: the third round decides");
            assert_eq!(decisions(&node), before + 3, "{key}: two rivals and one");
            let after = snapshot(&node).snapshot().refs.clone();
            assert_eq!(
                after.get(&command.name).copied(),
                match command.proposed_new {
                    ProposedNew::Update(oid) => Some(oid),
                    ProposedNew::Delete => None,
                }
            );
            // The same key finds that decision and adds none.
            assert_eq!(apply(&node, &[command], key).unwrap(), result);
            assert_eq!(decisions(&node), before + 3);
        }
        node.shutdown().unwrap();
    }
}

#[test]
fn a_rival_that_makes_the_request_impossible_is_named_as_the_reason() {
    for format in FORMATS {
        let scratch = Scratch::new();
        let (node, commits) = four_commits(&scratch, format);

        // The same branch exists now, at another commit.
        meet(vec![rival(create(TOPIC, commits[2]), "taken")]);
        let taken = apply(&node, &[create(TOPIC, commits[1])], "create").unwrap();
        assert_eq!(code(&taken), RefusalCode::ExpectedOldRefMismatch);
        assert_eq!(
            apply(&node, &[create(TOPIC, commits[1])], "create").unwrap(),
            taken
        );

        // The branch moved.
        let ours = advance("refs/heads/main", commits[0], commits[1]);
        meet(vec![rival(
            advance("refs/heads/main", commits[0], commits[2]),
            "moved",
        )]);
        let moved = apply(&node, &[ours.clone()], "update").unwrap();
        assert_eq!(code(&moved), RefusalCode::ExpectedOldRefMismatch);
        assert_eq!(apply(&node, &[ours], "update").unwrap(), moved);

        // The target can no longer be reached from any visible branch.
        let before = decisions(&node);
        meet(vec![rival(delete("refs/heads/side", commits[3]), "gone")]);
        let lost = [create("refs/heads/late", commits[3])];
        let raced = apply(&node, &lost, "unreachable").unwrap_err();
        assert_eq!(waiting(), 0);
        assert!(!raced.is_overtaken());
        // Sent again, without a rival: the same reason.
        let alone = apply(&node, &lost, "unreachable").unwrap_err();
        let [raced, alone] = [raced, alone].map(|refusal| format!("{refusal:?}"));
        assert!(raced.contains("ObjectClosureIncomplete"), "{raced}");
        assert_eq!(raced, alone);
        assert_eq!(decisions(&node), before + 1, "only the rival is decided");
        node.shutdown().unwrap();
    }
}

#[test]
fn a_branch_hidden_in_between_is_treated_as_hidden() {
    for format in FORMATS {
        let scratch = Scratch::new();
        let (node, commits) = four_commits(&scratch, format);
        let epoch = snapshot(&node).basis().body().policy_epoch;
        let before = decisions(&node);
        meet(vec![hide_secret(epoch)]);
        let hidden = [create("refs/heads/secret/plan", commits[1])];
        let refused = apply(&node, &hidden, "hidden");
        assert!(
            matches!(refused, Err(NodeWorkspaceRefusal::RefUnavailable)),
            "{refused:?}"
        );
        assert_eq!(decisions(&node), before + 1, "only the policy is decided");
        // A neighbour that the policy does not name is permitted.
        accepted(apply(
            &node,
            &[create("refs/heads/open/plan", commits[1])],
            "open",
        ));
        node.shutdown().unwrap();
    }
}

#[test]
fn a_request_decided_during_its_own_checks_gets_that_decision() {
    for format in FORMATS {
        let scratch = Scratch::new();
        let (node, commits) = four_commits(&scratch, format);
        let epoch = snapshot(&node).basis().body().policy_epoch;
        let command = create("refs/heads/secret/plan", commits[1]);
        let same = command.clone();
        // The client sends the request twice. The first copy commits, and then
        // the owner hides the branch, so the checks of the second would refuse.
        meet_before_checks(Box::new(move |node| {
            Box::pin(async move {
                rival(same, "twice")(node).await;
                hide_secret(epoch)(node).await;
            })
        }));
        let before = decisions(&node);
        let answered = accepted(apply(&node, &[command.clone()], "twice"));
        assert_eq!(decisions(&node), before + 2, "the first copy, the policy");
        assert_eq!(apply(&node, &[command.clone()], "twice").unwrap(), answered);
        // Under another key it is a new request, and the branch is hidden.
        assert!(matches!(
            apply(&node, &[command], "once"),
            Err(NodeWorkspaceRefusal::RefUnavailable)
        ));
        node.shutdown().unwrap();
    }
}

#[test]
fn a_command_overtaken_in_every_round_stays_undecided_and_its_key_usable() {
    for format in FORMATS {
        let scratch = Scratch::new();
        let (node, commits) = four_commits(&scratch, format);
        let before = decisions(&node);
        let command = [create(TOPIC, commits[1])];
        meet(vec![
            rival(create(RIVAL, commits[2]), "first"),
            rival(delete(RIVAL, commits[2]), "second"),
            rival(create(RIVAL, commits[2]), "third"),
        ]);
        let request = node.request_context();
        let limits = AdmissionLimits {
            max_cas_replans: 3,
            ..AdmissionLimits::default()
        };
        let overtaken = node
            .runtime()
            .block_on(node.admit_branch_updates_durable_in(
                &request,
                &session("ours"),
                &command,
                limits,
            ))
            .unwrap_err();
        assert!(overtaken.is_overtaken(), "{overtaken}");
        assert!(overtaken.to_string().contains("nothing was decided"));
        assert_eq!(waiting(), 0);
        assert_eq!(decisions(&node), before + 3, "the three rivals only");
        assert!(
            !snapshot(&node)
                .snapshot()
                .refs
                .contains_key(&reference(TOPIC))
        );

        accepted(apply(&node, &command, "ours"));
        assert_eq!(decisions(&node), before + 4);
        node.shutdown().unwrap();
    }
}
