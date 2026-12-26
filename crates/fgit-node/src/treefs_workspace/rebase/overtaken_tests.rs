//! Reviewed candidates that another transaction overtakes (frankengit-dbez4):
//! `fg rebase apply`, `fg patch apply` and `fg workspace apply`. The same
//! bundle is checked again at the newer head instead of being refused for the
//! lost race.
use super::apply_tests::{one_commit_bundle, prepared, snapshot};
use super::*;
use crate::smart_http::overtaken_push::hide;
use crate::tests::rival_publication::{Rival, meet, meet_before_checks, waiting};
use crate::{LoopbackReceiveSession, NodeWorkspaceRefusal};
use fgit_admission::{AdmissionLimits, AdmissionResult};
use fgit_authority::{ExpectedOld, IdempotencyKey, ProposedNew, RefCommand};
use fgit_types::RefusalCode;

const FORMATS: [GitHashAlgorithm; 2] = [GitHashAlgorithm::Sha1, GitHashAlgorithm::Sha256];

#[derive(Clone, Copy, Debug)]
enum Kind {
    Rebase,
    Workspace,
}
const KINDS: [Kind; 2] = [Kind::Rebase, Kind::Workspace];

/// A reviewed update of `refs/heads/topic`, as its command sends it.
#[derive(Clone)]
struct Reviewed {
    kind: Kind,
    source: GitOid,
    onto: GitOid,
    candidate: GitOid,
    bundle: Vec<u8>,
}

impl Reviewed {
    fn new(node: &OneNode, f: &Fixture, format: GitHashAlgorithm, kind: Kind) -> Self {
        let (candidate, bundle) = match kind {
            Kind::Rebase => prepared(node, f, false),
            Kind::Workspace => {
                let source = node.read_git_object(f.source).unwrap();
                let tree = source
                    .payload()
                    .split(|byte| *byte == b'\n')
                    .next()
                    .unwrap();
                let mut body = tree.to_vec();
                body.extend(format!(
                    "\nparent {}\nauthor Test <test@example.invalid> 1 +0000\ncommitter Test <test@example.invalid> 1 +0000\n\nreviewed\n",
                    f.source,
                ).as_bytes());
                one_commit_bundle(format, f.source, body)
            }
        };
        Self {
            kind,
            source: f.source,
            onto: f.target,
            candidate,
            bundle,
        }
    }

    async fn send(
        &self,
        node: &OneNode,
        key: &str,
    ) -> Result<AdmissionResult, NodeWorkspaceRefusal> {
        let request = node.request_context();
        match self.kind {
            Kind::Rebase => {
                Box::pin(node.apply_rebase_bundle_durable_in(
                    &request,
                    principal(),
                    key.as_bytes(),
                    &topic_ref(),
                    self.source,
                    self.onto,
                    self.candidate,
                    &self.bundle,
                ))
                .await
            }
            Kind::Workspace => {
                Box::pin(node.apply_workspace_bundle_durable_in(
                    &request,
                    principal(),
                    key.as_bytes(),
                    &topic_ref(),
                    self.source,
                    self.candidate,
                    &self.bundle,
                ))
                .await
            }
        }
    }

    fn apply(&self, node: &OneNode, key: &str) -> Result<AdmissionResult, NodeWorkspaceRefusal> {
        node.runtime().block_on(self.send(node, key))
    }
}

/// Another writer's branch command, committed between two of our steps.
fn rival(name: String, old: ExpectedOld, new: GitOid) -> Rival {
    Box::new(move |node| {
        Box::pin(async move {
            let command = RefCommand {
                name: RefName::try_new(name.as_bytes()).unwrap(),
                expected_old: old,
                proposed_new: ProposedNew::Update(new),
                force: false,
            };
            let session = LoopbackReceiveSession::authenticated(
                principal(),
                IdempotencyKey::new(format!("rival {name}").into_bytes()).unwrap(),
            );
            committed(
                node.admit_branch_updates_durable_in(
                    &node.request_context(),
                    &session,
                    &[command],
                    AdmissionLimits::default(),
                )
                .await
                .unwrap(),
            );
        })
    })
}

/// So many rivals that each hide a name of their own. A finished check holds
/// only for one policy, so each of them costs a round.
fn rivals(count: usize) -> Vec<Rival> {
    (0..count)
        .map(|n| hide(format!("rival {n}"), format!("refs/private-{n}")))
        .collect()
}

fn committed(result: AdmissionResult) -> AdmissionResult {
    assert!(
        matches!(
            result.commands[0].terminal.outcome,
            DecisionOutcome::Committed { .. }
        ),
        "{result:?}"
    );
    result
}

fn decisions(node: &OneNode) -> u64 {
    snapshot(node)
        .basis()
        .body()
        .latest_decision_sequence
        .map_or(0, |sequence| sequence.get())
}

fn topic(node: &OneNode) -> GitOid {
    snapshot(node).snapshot().refs[&topic_ref()]
}

/// Runs one case for both commands in both object formats.
fn each(case: impl Fn(&OneNode, &Fixture, &Reviewed)) {
    for format in FORMATS {
        for kind in KINDS {
            let scratch = Scratch::new();
            let (node, f) = fixture(&scratch, format, false);
            let reviewed = Reviewed::new(&node, &f, format, kind);
            case(&node, &f, &reviewed);
            assert_eq!(waiting(), 0, "{kind:?}: every rival was met");
            node.shutdown().unwrap();
        }
    }
}

#[test]
fn a_reviewed_update_that_lost_the_head_is_checked_again_and_decided_once() {
    each(|node, _, reviewed| {
        let before = decisions(node);
        meet(rivals(2));
        let result = committed(reviewed.apply(node, "ours").unwrap());
        assert_eq!(decisions(node), before + 3, "two rivals and one");
        assert_eq!(topic(node), reviewed.candidate);
        // The same key finds that decision and adds none.
        assert_eq!(reviewed.apply(node, "ours").unwrap(), result);
        assert_eq!(decisions(node), before + 3);
    });
}

#[test]
fn a_rival_that_changes_nothing_the_check_read_costs_no_round() {
    each(|node, f, reviewed| {
        let before = decisions(node);
        // Another branch on a commit that a branch shows already.
        let same = |name: &str| rival(name.into(), ExpectedOld::Absent, f.target);
        meet(vec![same("refs/heads/first"), same("refs/heads/second")]);
        committed(reviewed.apply(node, "ours").unwrap());
        assert_eq!(waiting(), 1, "published in the first round");
        assert_eq!(decisions(node), before + 2, "one rival and ours");
        assert_eq!(topic(node), reviewed.candidate);
        meet(Vec::new());
    });
}

#[test]
fn a_moved_source_branch_is_named_as_the_reason() {
    each(|node, f, reviewed| {
        meet(vec![rival(
            "refs/heads/topic".into(),
            ExpectedOld::Exactly(f.source),
            f.advanced,
        )]);
        let refused = reviewed.apply(node, "ours").unwrap();
        assert!(
            matches!(
                refused.commands[0].terminal.outcome,
                DecisionOutcome::Refused {
                    code: RefusalCode::ExpectedOldRefMismatch,
                    ..
                }
            ),
            "{refused:?}"
        );
        assert_eq!(topic(node), f.advanced);
        assert_eq!(reviewed.apply(node, "ours").unwrap(), refused);
    });
}

#[test]
fn a_branch_hidden_in_between_is_answered_like_a_hidden_branch() {
    each(|node, _, reviewed| {
        let before = decisions(node);
        meet(vec![hide("hide".into(), "refs/heads/topic".into())]);
        for key in ["raced", "alone"] {
            let error = reviewed.apply(node, key).unwrap_err();
            assert!(
                matches!(error, NodeWorkspaceRefusal::RefUnavailable),
                "{key}: {error:?}"
            );
        }
        assert_eq!(decisions(node), before + 1, "only the policy is decided");
        assert_eq!(topic(node), reviewed.source);
    });
}

#[test]
fn an_update_decided_during_its_own_checks_gets_that_decision() {
    each(|node, _, reviewed| {
        let before = decisions(node);
        // The client sends the request twice. The first copy is overtaken, and
        // before it is checked again the second one commits and the owner hides
        // the branch, so the new check would refuse.
        let twice = reviewed.clone();
        meet(vec![hide("first".into(), "refs/private".into())]);
        meet_before_checks(Box::new(move |node| {
            Box::pin(async move {
                committed(twice.send(node, "twice").await.unwrap());
                hide("second".into(), "refs/heads/topic".into())(node).await;
            })
        }));
        let answered = committed(reviewed.apply(node, "twice").unwrap());
        assert_eq!(decisions(node), before + 3, "two policies, the second copy");
        assert_eq!(reviewed.apply(node, "twice").unwrap(), answered);
        assert_eq!(topic(node), reviewed.candidate);
    });
}

#[test]
fn an_update_overtaken_in_every_round_stays_undecided_and_its_key_usable() {
    let rounds = AdmissionLimits::default().max_cas_replans;
    each(|node, _, reviewed| {
        let before = decisions(node);
        meet(rivals(rounds));
        let overtaken = reviewed.apply(node, "ours").unwrap_err();
        assert!(overtaken.is_overtaken(), "{overtaken}");
        assert!(overtaken.to_string().contains("nothing was decided"));
        assert_eq!(waiting(), 0);
        assert_eq!(decisions(node), before + rounds as u64, "the rivals only");
        assert_eq!(topic(node), reviewed.source);
        assert!(node.read_git_object(reviewed.candidate).is_err());

        committed(reviewed.apply(node, "ours").unwrap());
        assert_eq!(decisions(node), before + rounds as u64 + 1);
        assert_eq!(topic(node), reviewed.candidate);
    });
}
