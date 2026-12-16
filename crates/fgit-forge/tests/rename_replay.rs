//! Public native-byte fixtures for exact-rename replay and linear rebase.
//! The shared fixture never installs generated objects into the original source.
use fgit_crypto::{GitObjectKind, git_object_id};
use fgit_forge::preparation;
use fgit_types::{GitHashAlgorithm, GitOid};
use preparation::rebase::resolutions::{
    RebaseCommitResolution, prepare_resolved_rebase, prepare_resolved_rebase_with_profile,
};
use preparation::rebase::{
    EmptyCommitPolicy, PreparedRebase, RebaseCommitMetadata, RebaseCommitter, RebaseError,
    RebaseObjectSource, RebasePreparation, RebaseRequest, RebaseStepKind, RebaseStop,
    prepare_rebase, prepare_rebase_with_profile,
};
use preparation::renames::RenameRefusal;
use preparation::replay::{
    PreparedReplay, ReplayDirection, ReplayError, ReplayPreparation, ReplayProfile, ReplayRequest,
    prepare_replay, prepare_replay_with_profile, prepare_resolved_replay,
    prepare_resolved_replay_with_profile,
};
use preparation::resolution::{ConflictResolution, ResolutionChoice, ResolutionError};
use preparation::{
    CommitInput, ConflictKind, MergeObjectSource, MergeSourceError, PlannedMergeObject,
    PreparationError, PreparationLimits,
};
use std::collections::BTreeSet;

#[path = "../src/preparation/queue_prefix/tests/support.rs"]
pub mod support;
use support::{BASE, FIRST, File, MERGED_FIRST, Source, TARGET, THIRD, metadata};

const EXACT: ReplayProfile = ReplayProfile::ExactRenamesV1;
const PATH: ReplayProfile = ReplayProfile::PathMergeV1;
const MOVED: &[u8] = b"new/nested/raw-\xff";
const FINAL: &[u8] = b"ONE\ntwo\nthree\nfour\nfive\nsix\nSEVEN\neight\nNINE\nten\n";

impl RebaseObjectSource for Source {
    fn rebase_metadata(&self, id: GitOid) -> Result<RebaseCommitMetadata, MergeSourceError> {
        self.checkpoint()?;
        let (kind, body) = self
            .objects
            .get(&id)
            .ok_or(MergeSourceError::Unavailable(id))?;
        if *kind != GitObjectKind::Commit {
            return Err(MergeSourceError::InvalidObject(id));
        }
        let split = body
            .windows(2)
            .position(|pair| pair == b"\n\n")
            .ok_or(MergeSourceError::InvalidObject(id))?;
        let lines: Vec<_> = body[..split].split(|byte| *byte == b'\n').collect();
        let author = lines
            .iter()
            .find_map(|line| line.strip_prefix(b"author "))
            .ok_or(MergeSourceError::InvalidObject(id))?;
        Ok(RebaseCommitMetadata {
            author: author.to_vec(),
            encoding: lines
                .iter()
                .find_map(|line| line.strip_prefix(b"encoding "))
                .map(<[u8]>::to_vec),
            message: body[split + 2..].to_vec(),
        })
    }
}

fn raw_commit(s: &mut Source, files: &[File<'_>], parent: GitOid, message: &[u8]) -> GitOid {
    let tree = s.write_tree(files);
    let mut body = format!("tree {tree}\nparent {parent}\n").into_bytes();
    body.extend_from_slice(
        b"author Original <original@example.invalid> 17 -0430\n\
          committer Before <before@example.invalid> 19 +0000\n\
          encoding ISO-8859-1\n\n",
    );
    body.extend_from_slice(message);
    let id = git_object_id(s.format, GitObjectKind::Commit, &body);
    s.commits.insert(
        id,
        CommitInput {
            tree,
            parents: vec![parent],
        },
    );
    s.objects.insert(id, (GitObjectKind::Commit, body));
    id
}

fn committer() -> RebaseCommitter {
    RebaseCommitter {
        identity: "Rebaser <rebaser@example.invalid>".into(),
        timestamp: 101,
    }
}

const fn request(target: GitOid, selected: GitOid) -> ReplayRequest {
    ReplayRequest {
        direction: ReplayDirection::CherryPick,
        target,
        source_tip: selected,
        selected_commit: selected,
        mainline: None,
    }
}

fn pair(
    format: GitHashAlgorithm,
    base: &[File<'_>],
    target: &[File<'_>],
    selected: &[File<'_>],
) -> (Source, ReplayRequest) {
    let mut s = Source::new(format);
    let base = s.write_commit(base, &[], "base");
    let target = s.write_commit(target, &[base], "target");
    let selected = s.write_commit(selected, &[base], "selected");
    (s, request(target, selected))
}

fn pick(
    s: &Source,
    request: ReplayRequest,
    profile: ReplayProfile,
    limits: PreparationLimits,
) -> Result<ReplayPreparation, ReplayError> {
    prepare_replay_with_profile(s, s.format, request, &metadata(), limits, profile)
}

fn clean(result: Result<ReplayPreparation, ReplayError>) -> PreparedReplay {
    match result.unwrap() {
        ReplayPreparation::Clean(plan) => plan,
        other => panic!("expected clean replay, got {other:?}"),
    }
}

fn clean_rebase(result: Result<RebasePreparation, RebaseError>) -> PreparedRebase {
    match result.unwrap() {
        RebasePreparation::Clean(plan) => plan,
        other => panic!("expected clean rebase, got {other:?}"),
    }
}

fn expected_tree(s: &Source, files: &[File<'_>]) -> GitOid {
    // Expected native bytes are independently serialized outside the source
    // presented to production. A missing emitted dependency cannot hide here.
    s.clone().write_tree(files)
}

fn assert_complete_objects(s: &Source, objects: &[PlannedMergeObject], head: GitOid) {
    assert!(objects.windows(2).all(|pair| pair[0].id < pair[1].id));
    let mut imported = s.clone();
    imported.stop.set(usize::MAX);
    imported.polls.set(0);
    imported.install(objects);
    let mut seen = BTreeSet::new();
    let mut pending = vec![head];
    while let Some(id) = pending.pop() {
        if !seen.insert(id) {
            continue;
        }
        let (kind, body) = imported
            .objects
            .get(&id)
            .expect("complete native dependency closure");
        assert_eq!(git_object_id(s.format, *kind, body), id);
        match kind {
            GitObjectKind::Commit => {
                let commit = imported.commit(id).unwrap();
                pending.push(commit.tree);
                pending.extend(commit.parents);
            }
            GitObjectKind::Tree => {
                for entry in imported.tree(id).unwrap() {
                    if entry.mode != 0o160000 {
                        pending.push(entry.oid);
                    }
                }
            }
            GitObjectKind::Blob => {}
            other => panic!("unexpected object kind {other:?}"),
        }
    }
    assert!(
        objects.iter().all(|object| seen.contains(&object.id)),
        "comparison-only generated objects must not escape"
    );
}

fn assert_replay_parent(s: &Source, plan: &PreparedReplay) {
    let m = metadata();
    let mut expected = format!(
        "tree {}\nparent {}\nauthor {} {} +0000\ncommitter {} {} +0000\n\n",
        plan.tree, plan.coordinates.request.target, m.author, m.timestamp, m.committer, m.timestamp,
    )
    .into_bytes();
    expected.extend_from_slice(&m.message);
    let commit = plan
        .objects
        .iter()
        .find(|object| object.id == plan.commit)
        .unwrap();
    assert_eq!(commit.body, expected);
    assert_eq!(
        plan.commit,
        git_object_id(s.format, GitObjectKind::Commit, &expected)
    );
    assert_complete_objects(s, &plan.objects, plan.commit);
}

#[test]
fn exact_cherry_pick_carries_edits_and_modes_across_moves_on_either_side() {
    for format in [GitHashAlgorithm::Sha1, GitHashAlgorithm::Sha256] {
        for target_moves in [true, false] {
            let base = [(b"old/file".as_slice(), b"base\n".as_slice(), 0o100644)];
            let moved = [(MOVED, b"base\n".as_slice(), 0o100755)];
            let edited = [(b"old/file".as_slice(), b"edited\n".as_slice(), 0o100644)];
            let (mut s, mut r) = if target_moves {
                pair(format, &base, &moved, &edited)
            } else {
                pair(format, &base, &edited, &moved)
            };
            let later = s.write_commit(
                &[(b"unselected", b"later source work", 0o100644)],
                &[r.selected_commit],
                "not the selected patch",
            );
            r.source_tip = later;
            let legacy =
                prepare_replay(&s, format, r, &metadata(), PreparationLimits::default()).unwrap();
            assert_eq!(
                legacy,
                pick(&s, r, PATH, PreparationLimits::default()).unwrap()
            );
            assert!(matches!(legacy, ReplayPreparation::Conflicted { .. }));
            let plan = clean(pick(&s, r, EXACT, PreparationLimits::default()));
            assert_eq!(
                plan.tree,
                expected_tree(&s, &[(MOVED, b"edited\n", 0o100755)])
            );
            assert_eq!(plan.coordinates.request, r);
            assert_eq!(
                plan,
                clean(pick(&s, r, EXACT, PreparationLimits::default()))
            );
            assert!(
                !plan
                    .objects
                    .iter()
                    .any(|o| o.id == later || o.id == r.selected_commit)
            );
            assert_replay_parent(&s, &plan);
        }
    }
}

#[test]
fn exact_revert_transports_inverse_content_and_inverse_moves() {
    for format in [GitHashAlgorithm::Sha1, GitHashAlgorithm::Sha256] {
        // The selected commit edited a file; a later target moved those bytes.
        let (s, mut r) = pair(
            format,
            &[(b"old/file", b"before\n", 0o100644)],
            &[(MOVED, b"after\n", 0o100755)],
            &[(b"old/file", b"after\n", 0o100644)],
        );
        r.direction = ReplayDirection::Revert;
        let plan = clean(pick(&s, r, EXACT, PreparationLimits::default()));
        assert_eq!(
            plan.tree,
            expected_tree(&s, &[(MOVED, b"before\n", 0o100755)])
        );
        assert_replay_parent(&s, &plan);

        // The selected commit moved a file; its inverse moves later edits back.
        let (s, mut r) = pair(
            format,
            &[(b"old/file", b"base\n", 0o100644)],
            &[(MOVED, b"later edit\n", 0o100755)],
            &[(MOVED, b"base\n", 0o100644)],
        );
        r.direction = ReplayDirection::Revert;
        let plan = clean(pick(&s, r, EXACT, PreparationLimits::default()));
        assert_eq!(
            plan.tree,
            expected_tree(&s, &[(b"old/file", b"later edit\n", 0o100755)])
        );
        assert_replay_parent(&s, &plan);
    }
}

fn resolution_fixture(format: GitHashAlgorithm) -> (Source, ReplayRequest) {
    pair(
        format,
        &[
            (b"old/file", b"base\n", 0o100644),
            (b"conflict", b"base\n", 0o100644),
        ],
        &[
            (MOVED, b"base\n", 0o100755),
            (b"conflict", b"target\n", 0o100644),
        ],
        &[
            (b"old/file", b"changed\n", 0o100644),
            (b"conflict", b"source\n", 0o100644),
        ],
    )
}

fn recipe(choice: ResolutionChoice) -> ConflictResolution {
    ConflictResolution {
        path: b"conflict".to_vec(),
        choice,
    }
}

#[test]
fn explicit_resolution_reuses_aligned_trees_and_accepts_only_actual_conflicts() {
    for format in [GitHashAlgorithm::Sha1, GitHashAlgorithm::Sha256] {
        let (s, r) = resolution_fixture(format);
        let original_objects = s.objects.clone();
        let ReplayPreparation::Conflicted { conflicts, .. } =
            pick(&s, r, EXACT, PreparationLimits::default()).unwrap()
        else {
            panic!("one exact conflict expected");
        };
        assert_eq!(conflicts.len(), 1);
        assert_eq!(conflicts[0].path, b"conflict");
        assert_eq!(conflicts[0].kind, ConflictKind::Content);
        for (choice, content) in [
            (ResolutionChoice::Base, Some(b"base\n".as_slice())),
            (ResolutionChoice::Ours, Some(b"target\n".as_slice())),
            (ResolutionChoice::Theirs, Some(b"source\n".as_slice())),
            (ResolutionChoice::Delete, None),
            (
                ResolutionChoice::File {
                    mode: 0o100644,
                    bytes: b"resolved\0\xff\r\n".to_vec(),
                },
                Some(b"resolved\0\xff\r\n".as_slice()),
            ),
        ] {
            let choices = [recipe(choice)];
            let result = prepare_resolved_replay_with_profile(
                &s,
                format,
                r,
                &choices,
                &metadata(),
                PreparationLimits::default(),
                EXACT,
            )
            .unwrap();
            assert_eq!(result.resolutions.len(), 1);
            assert_eq!(result.resolutions[0].conflict, conflicts[0]);
            let plan = clean(Ok(result.outcome));
            let mut expected = vec![(MOVED, b"changed\n".as_slice(), 0o100755)];
            if let Some(content) = content {
                expected.push((b"conflict", content, 0o100644));
            }
            assert_eq!(plan.tree, expected_tree(&s, &expected));
            assert_replay_parent(&s, &plan);
        }
        let choices = [recipe(ResolutionChoice::Theirs)];
        assert!(matches!(
            prepare_resolved_replay(&s, format, r, &choices, &metadata(), PreparationLimits::default()),
            Err(ReplayError::Resolution(error)) if matches!(*error, ResolutionError::Unresolved(_))
        ));
        assert!(matches!(
            prepare_resolved_replay_with_profile(
                &s, format, r, &[], &metadata(), PreparationLimits::default(), EXACT,
            ),
            Err(ReplayError::Resolution(error)) if matches!(*error, ResolutionError::Unresolved(_))
        ));
        let extra = [
            recipe(ResolutionChoice::Theirs),
            ConflictResolution {
                path: MOVED.to_vec(),
                choice: ResolutionChoice::Delete,
            },
        ];
        assert!(matches!(
            prepare_resolved_replay_with_profile(
                &s, format, r, &extra, &metadata(), PreparationLimits::default(), EXACT,
            ),
            Err(ReplayError::Resolution(error))
                if matches!(*error, ResolutionError::NonConflictPath(ref path) if path == MOVED)
        ));
        assert_eq!(
            s.objects, original_objects,
            "preparation never installs its candidates"
        );
    }
}

fn rebase_fixture(format: GitHashAlgorithm) -> (Source, RebaseRequest, Vec<GitOid>, Vec<GitOid>) {
    let mut s = Source::new(format);
    let stable = (
        b"stable/keep".as_slice(),
        b"original\0bytes".as_slice(),
        0o100644,
    );
    let upstream = s.write_commit(&[(b"old/file", BASE, 0o100644), stable], &[], "upstream");
    let onto = s.write_commit(
        &[(b"old/file", TARGET, 0o100755), stable],
        &[upstream],
        "onto",
    );
    let first = raw_commit(
        &mut s,
        &[(MOVED, BASE, 0o100644), stable],
        upstream,
        b"move\r\n\xff",
    );
    let second = raw_commit(
        &mut s,
        &[(MOVED, FIRST, 0o100644), stable],
        first,
        b"edit\0second",
    );
    let third = raw_commit(
        &mut s,
        &[(MOVED, THIRD, 0o100644), stable],
        second,
        b"third\n",
    );
    let empty = raw_commit(
        &mut s,
        &[(MOVED, THIRD, 0o100644), stable],
        third,
        b"originally empty",
    );
    let expected = [TARGET, MERGED_FIRST, FINAL, FINAL]
        .map(|body| expected_tree(&s, &[(MOVED, body, 0o100755), stable]))
        .to_vec();
    (
        s,
        RebaseRequest {
            source_tip: empty,
            upstream,
            onto,
            empty: EmptyCommitPolicy::Stop,
        },
        vec![first, second, third, empty],
        expected,
    )
}

fn assert_rebase_metadata(s: &Source, plan: &PreparedRebase) {
    let mut parent = plan.request.onto;
    for step in &plan.steps {
        if step.kind == RebaseStepKind::DroppedEmpty {
            assert_eq!(step.rewritten, parent);
            continue;
        }
        let original = s.rebase_metadata(step.original).unwrap();
        let mut body = format!("tree {}\nparent {parent}\nauthor ", step.tree).into_bytes();
        body.extend_from_slice(&original.author);
        body.extend_from_slice(b"\ncommitter Rebaser <rebaser@example.invalid> 101 +0000\n");
        if let Some(encoding) = original.encoding {
            body.extend_from_slice(b"encoding ");
            body.extend_from_slice(&encoding);
            body.push(b'\n');
        }
        body.push(b'\n');
        body.extend_from_slice(&original.message);
        let actual = plan
            .objects
            .iter()
            .find(|o| o.id == step.rewritten)
            .unwrap();
        assert_eq!(actual.body, body);
        assert_eq!(
            step.rewritten,
            git_object_id(s.format, GitObjectKind::Commit, &body)
        );
        parent = step.rewritten;
    }
    assert_eq!(plan.commit, parent);
    assert_complete_objects(s, &plan.objects, plan.commit);
}

#[test]
fn complete_rebase_retains_generated_parents_and_reuses_generated_tree_and_blob_bytes() {
    for format in [GitHashAlgorithm::Sha1, GitHashAlgorithm::Sha256] {
        let (s, r, originals, expected) = rebase_fixture(format);
        let legacy =
            prepare_rebase(&s, format, r, &committer(), PreparationLimits::default()).unwrap();
        assert_eq!(
            legacy,
            prepare_rebase_with_profile(
                &s,
                format,
                r,
                &committer(),
                PreparationLimits::default(),
                PATH
            )
            .unwrap()
        );
        assert!(matches!(
            legacy,
            RebasePreparation::Stopped {
                reason: RebaseStop::Conflicted(_),
                ..
            }
        ));
        let plan = clean_rebase(prepare_rebase_with_profile(
            &s,
            format,
            r,
            &committer(),
            PreparationLimits::default(),
            EXACT,
        ));
        assert_eq!(
            plan.steps
                .iter()
                .map(|step| step.original)
                .collect::<Vec<_>>(),
            originals
        );
        assert_eq!(
            plan.steps.iter().map(|step| step.tree).collect::<Vec<_>>(),
            expected
        );
        assert_eq!(plan.steps[3].kind, RebaseStepKind::PreservedEmpty);
        assert_eq!(plan.tree, expected[3]);
        assert_rebase_metadata(&s, &plan);
        assert_eq!(
            plan,
            clean_rebase(prepare_rebase_with_profile(
                &s,
                format,
                r,
                &committer(),
                PreparationLimits::default(),
                EXACT,
            ))
        );
        assert!(matches!(
            prepare_rebase_with_profile(
                &s,
                format,
                r,
                &committer(),
                PreparationLimits {
                    max_content_merges: 1,
                    ..PreparationLimits::default()
                },
                EXACT,
            ),
            Err(RebaseError::Preparation(PreparationError::Budget(
                "content merges"
            )))
        ));
    }
}

#[test]
fn resolved_rebase_keeps_original_recipe_bindings_and_every_earlier_parent_dependency() {
    for format in [GitHashAlgorithm::Sha1, GitHashAlgorithm::Sha256] {
        let (mut s, replay) = resolution_fixture(format);
        let first = replay.selected_commit;
        let upstream = s.commits[&first].parents[0];
        let second = raw_commit(
            &mut s,
            &[
                (b"old/file", b"later\n", 0o100644),
                (b"conflict", b"source second\n", 0o100644),
            ],
            first,
            b"second with conflict\xff",
        );
        let r = RebaseRequest {
            source_tip: second,
            upstream,
            onto: replay.target,
            empty: EmptyCommitPolicy::Stop,
        };
        let recipes: Vec<_> = [
            (first, b"resolved one\n".as_slice()),
            (second, b"resolved two\n".as_slice()),
        ]
        .into_iter()
        .map(|(original, bytes)| RebaseCommitResolution {
            original,
            paths: vec![recipe(ResolutionChoice::File {
                mode: 0o100644,
                bytes: bytes.to_vec(),
            })],
        })
        .collect();
        let resolved = prepare_resolved_rebase_with_profile(
            &s,
            format,
            r,
            &committer(),
            PreparationLimits::default(),
            &recipes,
            EXACT,
        )
        .unwrap();
        assert_eq!(
            resolved
                .resolutions
                .iter()
                .map(|row| row.original)
                .collect::<Vec<_>>(),
            vec![first, second]
        );
        let plan = clean_rebase(Ok(resolved.preparation));
        assert_eq!(
            plan.steps[0].tree,
            expected_tree(
                &s,
                &[
                    (MOVED, b"changed\n", 0o100755),
                    (b"conflict", b"resolved one\n", 0o100644)
                ]
            )
        );
        assert_eq!(
            plan.steps[1].tree,
            expected_tree(
                &s,
                &[
                    (MOVED, b"later\n", 0o100755),
                    (b"conflict", b"resolved two\n", 0o100644)
                ]
            )
        );
        assert_rebase_metadata(&s, &plan);
        let partial = prepare_resolved_rebase_with_profile(
            &s,
            format,
            r,
            &committer(),
            PreparationLimits::default(),
            &recipes[..1],
            EXACT,
        )
        .unwrap();
        assert!(
            matches!(partial.preparation, RebasePreparation::Stopped { original, reason: RebaseStop::Conflicted(_), .. } if original == second)
        );
        assert!(
            prepare_resolved_rebase(
                &s,
                format,
                r,
                &committer(),
                PreparationLimits::default(),
                &recipes,
            )
            .is_err()
        );
        let mut wrong = recipes.clone();
        wrong[0].original = plan.steps[0].rewritten;
        assert!(matches!(
            prepare_resolved_rebase_with_profile(
                &s,
                format,
                r,
                &committer(),
                PreparationLimits::default(),
                &wrong,
                EXACT,
            ),
            Err(RebaseError::ResolutionOutsideSuffix(_))
        ));
    }
}

#[test]
fn ambiguous_divergent_deleted_occupied_and_attribute_moves_never_fall_back() {
    type AmbiguousMoveCase<'a> = (Vec<File<'a>>, Vec<File<'a>>, Vec<File<'a>>, u8);
    for format in [GitHashAlgorithm::Sha1, GitHashAlgorithm::Sha256] {
        let cases: Vec<AmbiguousMoveCase<'_>> = vec![
            (
                vec![(b"old", b"base", 0o100644)],
                vec![(b"left", b"base", 0o100644)],
                vec![(b"right", b"base", 0o100644)],
                0,
            ),
            (
                vec![(b"old", b"base", 0o100644)],
                vec![(b"new", b"base", 0o100644)],
                vec![],
                1,
            ),
            (
                vec![(b"a", b"base", 0o100644), (b"b", b"base", 0o100644)],
                vec![(b"new", b"base", 0o100644)],
                vec![(b"a", b"edited", 0o100644), (b"b", b"base", 0o100644)],
                2,
            ),
            (
                vec![(b"old", b"base", 0o100644)],
                vec![(b"new", b"base", 0o100644)],
                vec![
                    (b"old", b"edited", 0o100644),
                    (b"new", b"occupied", 0o100644),
                ],
                3,
            ),
            (
                vec![
                    (b"old", b"base", 0o100644),
                    (b".gitattributes", b"* merge=custom\n", 0o100644),
                ],
                vec![
                    (b"new", b"base", 0o100644),
                    (b".gitattributes", b"* merge=custom\n", 0o100644),
                ],
                vec![
                    (b"old", b"edited", 0o100644),
                    (b".gitattributes", b"* merge=custom\n", 0o100644),
                ],
                4,
            ),
        ];
        for (base, target, applied, kind) in cases {
            let (s, r) = pair(format, &base, &target, &applied);
            let Err(ReplayError::Preparation(PreparationError::Rename(error))) =
                pick(&s, r, EXACT, PreparationLimits::default())
            else {
                panic!("exact rename refusal expected for case {kind}");
            };
            assert!(matches!(
                (kind, error),
                (0, RenameRefusal::Divergent { .. })
                    | (1, RenameRefusal::RenameDelete { .. })
                    | (2, RenameRefusal::AmbiguousIdentity { .. })
                    | (3, RenameRefusal::DestinationOccupied { .. })
                    | (4, RenameRefusal::AttributesRequireDriver { .. })
            ));
        }
        let (s, r) = pair(
            format,
            &[(b"old", b"base", 0o100644)],
            &[(b"new", b"base", 0o100644)],
            &[(b"old", b"edited", 0o100644)],
        );
        let plan = clean(pick(&s, r, EXACT, PreparationLimits::default()));
        assert_eq!(
            plan.tree,
            expected_tree(&s, &[(b"new", b"edited", 0o100644)])
        );
        assert_replay_parent(&s, &plan);
    }
}

#[test]
fn root_selection_no_change_and_rebase_empty_policies_keep_their_meaning() {
    for format in [GitHashAlgorithm::Sha1, GitHashAlgorithm::Sha256] {
        let mut s = Source::new(format);
        let target = s.write_commit(&[(b"target", b"keep", 0o100644)], &[], "target root");
        let root = s.write_commit(&[(b"incoming", b"new", 0o100644)], &[], "source root");
        let r = request(target, root);
        assert_eq!(
            pick(&s, r, EXACT, PreparationLimits::default()).unwrap(),
            prepare_replay(&s, format, r, &metadata(), PreparationLimits::default()).unwrap()
        );
        let inaccessible = s.write_commit(
            &[(b"private", b"no disclosure", 0o100644)],
            &[],
            "outside selected history",
        );
        s.seen.borrow_mut().clear();
        assert!(matches!(
            pick(
                &s,
                ReplayRequest {
                    selected_commit: inaccessible,
                    ..r
                },
                EXACT,
                PreparationLimits::default()
            ),
            Err(ReplayError::CommitOutsideSourceHistory)
        ));
        assert!(!s.seen.borrow().contains(&inaccessible));

        let base = s.write_commit(&[(b"old", b"base", 0o100644)], &[], "base");
        let moved = [(MOVED, b"base".as_slice(), 0o100644)];
        let onto = s.write_commit(&moved, &[base], "target move");
        let source = s.write_commit(&moved, &[base], "same source move");
        assert!(matches!(
            pick(
                &s,
                request(onto, source),
                EXACT,
                PreparationLimits::default()
            )
            .unwrap(),
            ReplayPreparation::NoChange { .. }
        ));
        for empty in [
            EmptyCommitPolicy::Stop,
            EmptyCommitPolicy::Drop,
            EmptyCommitPolicy::Keep,
        ] {
            let r = RebaseRequest {
                source_tip: source,
                upstream: base,
                onto,
                empty,
            };
            let result = prepare_rebase_with_profile(
                &s,
                format,
                r,
                &committer(),
                PreparationLimits::default(),
                EXACT,
            )
            .unwrap();
            match empty {
                EmptyCommitPolicy::Stop => assert!(matches!(
                    result,
                    RebasePreparation::Stopped {
                        reason: RebaseStop::BecameEmpty,
                        ..
                    }
                )),
                EmptyCommitPolicy::Drop => {
                    let plan = clean_rebase(Ok(result));
                    assert_eq!(plan.commit, onto);
                    assert!(plan.objects.is_empty());
                    assert_eq!(plan.steps[0].kind, RebaseStepKind::DroppedEmpty);
                }
                EmptyCommitPolicy::Keep => assert_rebase_metadata(&s, &clean_rebase(Ok(result))),
            }
        }
    }
}

fn replay_cancelled(error: ReplayError) -> bool {
    match error {
        ReplayError::Preparation(error) => error.is_cancelled(),
        ReplayError::Resolution(error) => {
            matches!(*error, ResolutionError::Preparation(error) if error.is_cancelled())
        }
        _ => false,
    }
}
fn rebase_cancelled(error: RebaseError) -> bool {
    match error {
        RebaseError::Preparation(error) => error.is_cancelled(),
        RebaseError::Resolution { error, .. } => {
            matches!(error, ResolutionError::Preparation(error) if error.is_cancelled())
        }
        _ => false,
    }
}

#[test]
fn cancellation_at_every_exercised_checkpoint_and_shared_limits_return_no_candidate() {
    for format in [GitHashAlgorithm::Sha1, GitHashAlgorithm::Sha256] {
        let (s, r) = resolution_fixture(format);
        let choices = [recipe(ResolutionChoice::Theirs)];
        s.polls.set(0);
        prepare_resolved_replay_with_profile(
            &s,
            format,
            r,
            &choices,
            &metadata(),
            PreparationLimits::default(),
            EXACT,
        )
        .unwrap();
        let polls = s.polls.get();
        for stop in 1..=polls {
            s.polls.set(0);
            s.stop.set(stop);
            s.seen.borrow_mut().clear();
            assert!(
                replay_cancelled(
                    prepare_resolved_replay_with_profile(
                        &s,
                        format,
                        r,
                        &choices,
                        &metadata(),
                        PreparationLimits::default(),
                        EXACT,
                    )
                    .unwrap_err()
                ),
                "replay checkpoint {stop}"
            );
        }
        s.stop.set(usize::MAX);
        for limits in [
            PreparationLimits {
                max_tree_entries: 1,
                ..PreparationLimits::default()
            },
            PreparationLimits {
                max_objects: 1,
                ..PreparationLimits::default()
            },
            PreparationLimits {
                max_output_bytes: 1,
                ..PreparationLimits::default()
            },
        ] {
            assert!(matches!(
                pick(&s, r, EXACT, limits),
                Err(ReplayError::Preparation(error)) if error.is_resource_limit()
            ));
        }
        let (s, r, _, _) = rebase_fixture(format);
        s.polls.set(0);
        prepare_rebase_with_profile(
            &s,
            format,
            r,
            &committer(),
            PreparationLimits::default(),
            EXACT,
        )
        .unwrap();
        let polls = s.polls.get();
        for stop in 1..=polls {
            s.polls.set(0);
            s.stop.set(stop);
            s.seen.borrow_mut().clear();
            assert!(
                rebase_cancelled(
                    prepare_rebase_with_profile(
                        &s,
                        format,
                        r,
                        &committer(),
                        PreparationLimits::default(),
                        EXACT,
                    )
                    .unwrap_err()
                ),
                "rebase checkpoint {stop}"
            );
        }
        s.stop.set(usize::MAX);
    }
}
