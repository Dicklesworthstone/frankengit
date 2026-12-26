//! Bundles and ATP packages that another transaction overtakes
//! (frankengit-dbez4). The same request is checked again at the newer head
//! instead of being refused for the lost race.
use super::*;
use crate::atp_transfer::{
    AtpExportQuery, AtpImportOutcome, AtpImportQuery, AtpInventoryMode, AtpTransferRefusal,
};
use crate::smart_http::overtaken_push::hide;
use crate::tests::rival_publication::{Rival, meet, meet_before_checks, waiting};
use crate::{StreamBundleImportRefusal, StreamIncrementalBundleImportQuery};
use fgit_pack::full_bundle::fetch::BundleRefMapping;
use fgit_types::RefusalCode;

const FORMATS: [GitHashAlgorithm; 2] = [GitHashAlgorithm::Sha1, GitHashAlgorithm::Sha256];
const TOPIC: &str = "refs/heads/topic";
const SEED: &str = "refs/heads/seed";

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Kind {
    /// `fg bundle import`: self-contained, creates every ref it names.
    Import,
    /// `fg bundle fetch`: self-contained, creates one mapped ref.
    Fetch,
    /// `fg bundle sync-import`: borrows its prerequisite from the receiver.
    Sync,
    /// The same with `--file-backed`; `fg bundle fetch --incremental` too.
    FileSync,
    /// `fg bundle atp-import` and `fg fetch-atp`: reuse what the receiver has.
    Atp,
}
const KINDS: [Kind; 5] = [
    Kind::Import,
    Kind::Fetch,
    Kind::Sync,
    Kind::FileSync,
    Kind::Atp,
];

/// What a command reports that did not return a stored decision.
#[derive(Debug, Eq, PartialEq)]
enum Unpublished {
    Overtaken(String),
    Hidden,
    Other(String),
}
impl From<NodeWorkspaceRefusal> for Unpublished {
    fn from(error: NodeWorkspaceRefusal) -> Self {
        if error.is_overtaken() {
            return Self::Overtaken(error.to_string());
        }
        match error {
            NodeWorkspaceRefusal::RefUnavailable => Self::Hidden,
            error => Self::Other(format!("{error:?}")),
        }
    }
}
impl From<StreamBundleImportRefusal> for Unpublished {
    fn from(error: StreamBundleImportRefusal) -> Self {
        let overtaken = error.is_overtaken();
        match error {
            StreamBundleImportRefusal::Node(error) => {
                assert_eq!(overtaken, error.is_overtaken());
                (*error).into()
            }
            error => Self::Other(format!("{error:?}")),
        }
    }
}
impl From<AtpTransferRefusal> for Unpublished {
    fn from(error: AtpTransferRefusal) -> Self {
        if error.is_overtaken() {
            return Self::Overtaken(error.to_string());
        }
        match error {
            AtpTransferRefusal::RefUnavailable => Self::Hidden,
            error => Self::Other(format!("{error:?}")),
        }
    }
}

/// One command that creates `refs/heads/topic`, as its caller sends it.
#[derive(Clone)]
struct Cargo {
    kind: Kind,
    bytes: Vec<u8>,
    path: PathBuf,
}
impl Cargo {
    async fn send(
        &self,
        node: &OneNode,
        key: &str,
        limits: AdmissionLimits,
    ) -> Result<AdmissionResult, Unpublished> {
        let session = session(key);
        let request = node.import_request_context(None);
        let absent = [(reference(TOPIC), None)];
        Ok(match self.kind {
            Kind::Import => {
                Box::pin(node.import_full_git_bundle_durable_in(
                    &request,
                    &session,
                    &self.bytes,
                    limits,
                ))
                .await?
            }
            Kind::Fetch => {
                let mappings = [BundleRefMapping {
                    source: reference(TOPIC),
                    destination: reference(TOPIC),
                    expected_old: None,
                }];
                Box::pin(node.fetch_full_git_bundle_durable_in(
                    &request,
                    &session,
                    &self.bytes,
                    &mappings,
                    limits,
                ))
                .await?
            }
            Kind::Sync => {
                Box::pin(node.import_incremental_git_bundle_durable_in(
                    &request,
                    &session,
                    &self.bytes,
                    &absent,
                    limits,
                ))
                .await?
            }
            Kind::FileSync => {
                let mut input = fs::File::open(&self.path).unwrap();
                Box::pin(node.import_incremental_git_bundle_reader_durable_in(
                    &request,
                    &session,
                    &mut input,
                    &absent,
                    StreamIncrementalBundleImportQuery::default(),
                    limits,
                ))
                .await?
            }
            Kind::Atp => {
                let outcome = Box::pin(node.import_atp_transfer_durable_in(
                    &request,
                    &session,
                    &self.bytes,
                    &absent,
                    AtpImportQuery::default(),
                    limits,
                ))
                .await?;
                match outcome {
                    AtpImportOutcome::Committed { admission, .. } => admission,
                    AtpImportOutcome::RepairRequired { request, .. } => {
                        return Err(Unpublished::Other(format!(
                            "repair of {} objects",
                            request.missing().len()
                        )));
                    }
                }
            }
        })
    }
}

/// A receiver whose only branch `seed` shows `base`, and a command that brings
/// `child`, whose parent is `base`.
struct World {
    node: OneNode,
    base: GitOid,
    child: GitOid,
    /// The bundle that brought `seed`.
    seed: Vec<u8>,
    cargo: Cargo,
}
impl World {
    fn apply(&self, key: &str) -> Result<AdmissionResult, Unpublished> {
        self.within(key, AdmissionLimits::default().max_cas_replans)
    }

    fn within(&self, key: &str, rounds: usize) -> Result<AdmissionResult, Unpublished> {
        let limits = AdmissionLimits {
            max_cas_replans: rounds,
            ..AdmissionLimits::default()
        };
        self.node
            .runtime()
            .block_on(self.cargo.send(&self.node, key, limits))
    }

    fn decisions(&self) -> u64 {
        snapshot(&self.node)
            .basis()
            .body()
            .latest_decision_sequence
            .map_or(0, |sequence| sequence.get())
    }

    fn tip(&self, name: &str) -> Option<GitOid> {
        snapshot(&self.node)
            .snapshot()
            .refs
            .get(&reference(name))
            .copied()
    }

    fn assert_nothing_kept(&self) {
        assert_missing(&self.node, self.child);
        assert_staging_empty(&self.node);
    }
}

/// Runs one case for every command in both object formats.
fn each(kinds: &[Kind], case: impl Fn(&World, Kind)) {
    for format in FORMATS {
        for &kind in kinds {
            let source_root = Scratch::new();
            let (source, base, child, _) = fixture(&source_root, format);
            for (name, target) in [(SEED, base), (TOPIC, child)] {
                accepted(apply(&source, &[create(name, target)], name));
            }
            let only = |shown: &str| {
                let mut visibility = RefVisibility::new();
                for name in ["refs/heads/main", SEED, TOPIC] {
                    if name != shown {
                        visibility
                            .push_rule(name.as_bytes(), &Default::default())
                            .unwrap();
                    }
                }
                export(&source, &visibility).into_bytes()
            };
            let root = Scratch::new();
            let node = empty_node(&root, format);
            let seed = only(SEED);
            accepted(import(&node, &seed, "seed"));
            let bytes = match kind {
                Kind::Import | Kind::Fetch => only(TOPIC),
                Kind::Sync | Kind::FileSync => source
                    .runtime()
                    .block_on(source.export_incremental_git_bundle_in(
                        &source.request_context(),
                        &[reference(TOPIC)],
                        &[base],
                        &RefVisibility::new(),
                        None,
                    ))
                    .unwrap()
                    .1
                    .bytes()
                    .to_vec(),
                Kind::Atp => {
                    let shown = node
                        .runtime()
                        .block_on(node.atp_have_summary_in(
                            &node.request_context(),
                            &RefVisibility::new(),
                            AtpInventoryMode::ExactObjects,
                            None,
                        ))
                        .unwrap();
                    source
                        .runtime()
                        .block_on(source.export_atp_transfer_in(
                            &source.request_context(),
                            &RefVisibility::new(),
                            AtpExportQuery {
                                references: vec![reference(TOPIC)],
                                receiver_inventory: Some(shown.wire_bytes),
                                ..AtpExportQuery::default()
                            },
                        ))
                        .unwrap()
                        .package_bytes
                }
            };
            source.shutdown().unwrap();
            let path = source_root.0.join("cargo.bundle");
            fs::write(&path, &bytes).unwrap();
            let world = World {
                node,
                base,
                child,
                seed,
                cargo: Cargo { kind, bytes, path },
            };
            case(&world, kind);
            assert_eq!(waiting(), 0, "{kind:?}: every rival was met");
            world.node.shutdown().unwrap();
        }
    }
}

/// Another writer's branch command, committed between two of our steps.
fn rival(command: RefCommand, key: String) -> Rival {
    Box::new(move |node| {
        Box::pin(async move {
            accepted(
                node.admit_branch_updates_durable_in(
                    &node.request_context(),
                    &session(&key),
                    &[command],
                    AdmissionLimits::default(),
                )
                .await,
            );
        })
    })
}

/// So many rivals that each publish a branch of their own.
fn rivals(count: usize, target: GitOid) -> Vec<Rival> {
    (0..count)
        .map(|n| {
            let name = format!("refs/heads/rival-{n}");
            rival(create(&name, target), name)
        })
        .collect()
}

fn remove_seed(base: GitOid) -> RefCommand {
    RefCommand {
        name: reference(SEED),
        expected_old: ExpectedOld::Exactly(base),
        proposed_new: ProposedNew::Delete,
        force: false,
    }
}

fn committed(result: Result<AdmissionResult, Unpublished>) -> AdmissionResult {
    let result = result.unwrap();
    assert!(result.session.atomic);
    assert_eq!(result.session.tx_ids.len(), 1);
    assert!(
        result
            .commands
            .iter()
            .all(|command| matches!(command.terminal.outcome, DecisionOutcome::Committed { .. })),
        "{result:?}"
    );
    result
}

#[test]
fn a_transfer_that_lost_the_head_is_checked_again_and_decided_once() {
    each(&KINDS, |world, kind| {
        let before = world.decisions();
        meet(rivals(2, world.base));
        let result = committed(world.apply("ours"));
        assert_eq!(world.decisions(), before + 3, "{kind:?}: two rivals, one");
        assert_eq!(world.tip(TOPIC), Some(world.child));
        assert!(world.node.read_git_object(world.child).is_ok());
        assert_staging_empty(&world.node);
        // The same key finds that decision and adds none.
        assert_eq!(world.apply("ours").unwrap(), result);
        assert_eq!(world.decisions(), before + 3);
    });
}

#[test]
fn a_rival_that_took_the_destination_is_named_as_the_reason() {
    each(&KINDS, |world, kind| {
        meet(vec![rival(create(TOPIC, world.base), "taken".into())]);
        let refused = world.apply("ours").unwrap();
        assert!(
            refused.commands.iter().all(|command| matches!(
                command.terminal.outcome,
                DecisionOutcome::Refused {
                    code: RefusalCode::ExpectedOldRefMismatch,
                    ..
                }
            )),
            "{kind:?}: {refused:?}"
        );
        assert_eq!(world.tip(TOPIC), Some(world.base));
        world.assert_nothing_kept();
        assert_eq!(world.apply("ours").unwrap(), refused);
    });
}

#[test]
fn a_destination_hidden_in_between_is_answered_like_a_hidden_one() {
    let mapped = [Kind::Fetch, Kind::Sync, Kind::FileSync, Kind::Atp];
    each(&mapped, |world, kind| {
        let before = world.decisions();
        meet(vec![hide("hide".into(), TOPIC.into())]);
        for key in ["raced", "alone"] {
            assert_eq!(
                world.apply(key).unwrap_err(),
                Unpublished::Hidden,
                "{kind:?} {key}"
            );
        }
        assert_eq!(world.decisions(), before + 1, "only the policy is decided");
        assert_eq!(world.tip(TOPIC), None);
        world.assert_nothing_kept();
    });
}

#[test]
fn a_prerequisite_that_disappeared_is_never_borrowed_from_the_older_head() {
    each(&[Kind::Sync, Kind::FileSync], |world, kind| {
        let before = world.decisions();
        meet(vec![rival(remove_seed(world.base), "remove".into())]);
        let raced = world.apply("raced").unwrap_err();
        // The bytes are still stored, but no visible ref reaches them.
        assert!(world.node.read_git_object(world.base).is_ok());
        assert!(!matches!(raced, Unpublished::Overtaken(_)), "{raced:?}");
        assert_eq!(raced, world.apply("alone").unwrap_err(), "{kind:?}");
        assert_eq!(world.decisions(), before + 1, "only the deletion");
        world.assert_nothing_kept();
    });
    // An ATP receiver chose what to borrow from the older head. It decides
    // nothing, and the next attempt chooses again.
    each(&[Kind::Atp], |world, _| {
        let before = world.decisions();
        meet(vec![rival(remove_seed(world.base), "remove".into())]);
        let raced = world.apply("ours").unwrap_err();
        assert!(matches!(raced, Unpublished::Overtaken(_)), "{raced:?}");
        assert!(matches!(
            world.apply("ours").unwrap_err(),
            Unpublished::Other(_)
        ));
        assert_eq!(world.decisions(), before + 1, "only the deletion");
        world.assert_nothing_kept();
        // A plain branch command may not point at bytes that no ref shows.
        accepted(import(&world.node, &world.seed, "restore"));
        committed(world.apply("ours"));
        assert_eq!(world.decisions(), before + 3);
        assert_eq!(world.tip(TOPIC), Some(world.child));
    });
}

/// The commands that name their destination, so a hidden one is refused.
const MAPPED: [Kind; 3] = [Kind::Fetch, Kind::Sync, Kind::FileSync];

/// The client sends its request twice. The first copy commits, and then the
/// owner hides the branch, so the checks of the second would refuse.
fn first_copy(world: &World) -> Rival {
    let first = world.cargo.clone();
    Box::new(move |node| {
        Box::pin(async move {
            committed(first.send(node, "twice", AdmissionLimits::default()).await);
            hide("hide".into(), TOPIC.into())(node).await;
        })
    })
}

/// Both copies got one decision, and `others` were made beside it.
fn assert_decided_once(world: &World, answered: &AdmissionResult, before: u64, others: u64) {
    let kind = world.cargo.kind;
    assert_eq!(world.decisions(), before + others + 1, "{kind:?}");
    assert_eq!(&world.apply("twice").unwrap(), answered);
    assert_eq!(world.tip(TOPIC), Some(world.child));
    assert!(world.node.read_git_object(world.child).is_ok());
    // Under another key it is a new request, and the branch is hidden.
    assert_eq!(world.apply("once").unwrap_err(), Unpublished::Hidden);
}

#[test]
fn a_transfer_decided_before_its_first_check_gets_that_decision() {
    each(&MAPPED, |world, _| {
        let before = world.decisions();
        meet_before_checks(first_copy(world));
        let answered = committed(world.apply("twice"));
        assert_decided_once(world, &answered, before, 1);
    });
}

#[test]
fn a_transfer_decided_between_two_rounds_gets_that_decision() {
    each(&MAPPED, |world, _| {
        let before = world.decisions();
        let first = first_copy(world);
        let other: Rival = Box::new(move |node| {
            Box::pin(async move {
                hide("other".into(), "refs/private".into())(node).await;
                meet_before_checks(first);
            })
        });
        meet(vec![other]);
        let answered = committed(world.apply("twice"));
        assert_decided_once(world, &answered, before, 2);
    });
}

#[test]
fn a_transfer_overtaken_in_every_round_stays_undecided_and_its_key_usable() {
    each(&KINDS, |world, kind| {
        let before = world.decisions();
        meet(rivals(3, world.base));
        let error = world.within("ours", 3).unwrap_err();
        let Unpublished::Overtaken(text) = error else {
            panic!("{kind:?}: {error:?}");
        };
        assert!(text.contains("nothing was decided"), "{text}");
        assert_eq!(waiting(), 0);
        assert_eq!(world.decisions(), before + 3, "the three rivals only");
        assert_eq!(world.tip(TOPIC), None);
        world.assert_nothing_kept();

        committed(world.apply("ours"));
        assert_eq!(world.decisions(), before + 4);
        assert_eq!(world.tip(TOPIC), Some(world.child));
    });
}
