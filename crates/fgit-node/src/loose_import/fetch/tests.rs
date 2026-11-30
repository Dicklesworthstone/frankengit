//! Native-object unit tests of the exact production selector and parent walker.
//! File-backed authority and source custody are exercised by mapped_native_tests.
use super::*;
use std::cell::Cell;

fn reference(bytes: &[u8]) -> RefName {
    RefName::try_new(bytes).unwrap()
}
fn mapping(source: &[u8], destination: &[u8], old: Option<GitOid>) -> BundleRefMapping {
    BundleRefMapping {
        source: reference(source),
        destination: reference(destination),
        expected_old: old,
    }
}
fn object(format: GitHashAlgorithm, kind: ObjectType, body: Vec<u8>) -> (GitOid, LooseObject) {
    let id = fgit_crypto::git_object_id(format, kind, &body);
    (
        id,
        LooseObject {
            object_type: kind,
            declared_size: body.len(),
            body,
        },
    )
}
fn commit(format: GitHashAlgorithm, parents: &[GitOid], message: &str) -> (GitOid, LooseObject) {
    let tree = fgit_crypto::git_object_id(format, ObjectType::Tree, b"");
    let mut body = format!("tree {tree}\n");
    for parent in parents {
        body.push_str(&format!("parent {parent}\n"));
    }
    body.push_str(&format!(
        "author Test <test@example.invalid> 1 +0000\ncommitter Test <test@example.invalid> 1 +0000\n\n{message}\n"
    ));
    object(format, ObjectType::Commit, body.into_bytes())
}
fn limits(format: GitHashAlgorithm) -> ParseLimits {
    ParseLimits {
        tree_reference_bytes: format.digest_len(),
        ..ParseLimits::default()
    }
}
fn proof(
    maps: &[BundleRefMapping],
    selected: &BTreeMap<RefName, GitOid>,
    objects: &BTreeMap<GitOid, LooseObject>,
    work: usize,
    live: &mut impl FnMut() -> bool,
) -> Result<(), AncestryFailure<GitOid>> {
    let format = selected.values().next().unwrap().algorithm();
    require_fast_forwards(
        maps,
        selected,
        &limits(format),
        work,
        |id| objects.get(&id).cloned().ok_or(id),
        live,
    )
}

#[test]
fn selected_source_fanout_is_explicit_sorted_and_retains_namespace_kind() {
    for format in [GitHashAlgorithm::Sha1, GitHashAlgorithm::Sha256] {
        let (a, _) = commit(format, &[], "a");
        let (b, _) = commit(format, &[], "unselected");
        let source = BTreeMap::from([
            (reference(b"refs/heads/main"), a),
            (reference(b"refs/heads/unselected"), b),
        ]);
        let maps = vec![
            mapping(b"refs/heads/main", b"refs/tags/copied", None),
            mapping(b"refs/heads/main", b"refs/remotes/origin/main", None),
        ];
        let selected = select(&source, &maps, format, 2, &mut || true).unwrap();
        assert_eq!(
            selected.refs,
            BTreeMap::from([
                (reference(b"refs/remotes/origin/main"), a),
                (reference(b"refs/tags/copied"), a),
            ])
        );
        assert_eq!(selected.roots, vec![(a, Some(ObjectType::Commit)); 2]);
        assert!(!selected.refs.values().any(|id| *id == b));
        let mut reverse = maps.clone();
        reverse.reverse();
        assert_eq!(
            select(&source, &reverse, format, 2, &mut || true)
                .unwrap()
                .refs,
            selected.refs
        );
    }
}

#[test]
fn actual_second_parent_ancestry_passes_but_unrelated_selected_commit_is_not_ancestry() {
    for format in [GitHashAlgorithm::Sha1, GitHashAlgorithm::Sha256] {
        let (base, base_object) = commit(format, &[], "base");
        let (side, side_object) = commit(format, &[], "side");
        let (tip, tip_object) = commit(format, &[base, side], "merge");
        let (other, other_object) = commit(format, &[], "other selected root");
        let objects = BTreeMap::from([
            (base, base_object),
            (side, side_object),
            (tip, tip_object),
            (other, other_object),
        ]);
        let name = b"refs/remotes/origin/main";
        let selected = BTreeMap::from([
            (reference(name), tip),
            (reference(b"refs/remotes/origin/other"), other),
        ]);
        let maps = [mapping(b"refs/heads/main", name, Some(side))];
        proof(&maps, &selected, &objects, 32, &mut || true).unwrap();
        let wrong = [mapping(b"refs/heads/main", name, Some(other))];
        assert!(matches!(
            proof(&wrong, &selected, &objects, 32, &mut || true),
            Err(AncestryFailure::Refused(Refusal::NonFastForward))
        ));
        let (absent, _) = commit(format, &[], "not present");
        let missing = [mapping(b"refs/heads/main", name, Some(absent))];
        assert!(matches!(
            proof(&missing, &selected, &objects, 32, &mut || true),
            Err(AncestryFailure::Refused(Refusal::NonFastForward))
        ));
    }
}

#[test]
fn branch_creation_and_equal_tip_reassertion_still_require_real_commit_objects() {
    for format in [GitHashAlgorithm::Sha1, GitHashAlgorithm::Sha256] {
        let (blob, body) = object(format, ObjectType::Blob, b"opaque".to_vec());
        let (valid, valid_body) = commit(format, &[], "valid");
        for old in [None, Some(blob)] {
            let maps = [mapping(b"refs/tags/blob", b"refs/remotes/origin/main", old)];
            let refs = BTreeMap::from([(reference(b"refs/remotes/origin/main"), blob)]);
            let objects = BTreeMap::from([(blob, body.clone())]);
            assert!(matches!(
                proof(&maps, &refs, &objects, 2, &mut || true),
                Err(AncestryFailure::Refused(Refusal::TargetKind))
            ));
        }
        for old in [None, Some(valid)] {
            let maps = [mapping(b"refs/heads/main", b"refs/heads/main", old)];
            let refs = BTreeMap::from([(reference(b"refs/heads/main"), valid)]);
            proof(
                &maps,
                &refs,
                &BTreeMap::from([(valid, valid_body.clone())]),
                1,
                &mut || true,
            )
            .unwrap();
        }
    }
}

#[test]
fn tag_creation_and_same_value_reassertion_pass_but_replacement_refuses() {
    for format in [GitHashAlgorithm::Sha1, GitHashAlgorithm::Sha256] {
        let (value, _) = object(format, ObjectType::Blob, b"release note".to_vec());
        let (old, _) = object(format, ObjectType::Blob, b"old release".to_vec());
        let source = BTreeMap::from([(reference(b"refs/tags/release"), value)]);
        for expected in [None, Some(value)] {
            let maps = [mapping(
                b"refs/tags/release",
                b"refs/tags/mirrored",
                expected,
            )];
            let selected = select(&source, &maps, format, 1, &mut || true).unwrap();
            assert_eq!(selected.roots, vec![(value, None)]);
            proof(&maps, &selected.refs, &BTreeMap::new(), 0, &mut || true).unwrap();
        }
        let maps = [mapping(
            b"refs/tags/release",
            b"refs/tags/mirrored",
            Some(old),
        )];
        assert!(matches!(
            select(&source, &maps, format, 1, &mut || true),
            Err(Refusal::TagChanged)
        ));
    }
}

#[test]
fn aliases_unknown_sources_cross_formats_and_duplicate_destinations_are_not_inferred() {
    let (a, _) = commit(GitHashAlgorithm::Sha1, &[], "a");
    let (b, _) = commit(GitHashAlgorithm::Sha256, &[], "b");
    let source = BTreeMap::from([(reference(b"refs/heads/main"), a)]);
    let good = mapping(b"refs/heads/main", b"refs/remotes/origin/main", None);
    select(
        &source,
        &[good.clone()],
        GitHashAlgorithm::Sha1,
        1,
        &mut || true,
    )
    .unwrap();
    assert!(matches!(
        select(&source, &[], GitHashAlgorithm::Sha1, 1, &mut || true),
        Err(Refusal::MappingCount)
    ));
    assert!(matches!(
        select(
            &source,
            &[good.clone()],
            GitHashAlgorithm::Sha1,
            0,
            &mut || true
        ),
        Err(Refusal::MappingCount)
    ));
    let duplicate = mapping(b"refs/heads/alias", b"refs/remotes/origin/main", None);
    assert!(matches!(
        select(
            &source,
            &[good.clone(), duplicate],
            GitHashAlgorithm::Sha1,
            2,
            &mut || true
        ),
        Err(Refusal::DuplicateDestination)
    ));
    let unknown = mapping(b"refs/heads/absent", b"refs/heads/new", None);
    assert!(matches!(
        select(&source, &[unknown], GitHashAlgorithm::Sha1, 1, &mut || true),
        Err(Refusal::SourceMissing)
    ));
    let wrong_format = mapping(b"refs/heads/main", b"refs/heads/new", Some(b));
    assert!(matches!(
        select(
            &source,
            &[wrong_format],
            GitHashAlgorithm::Sha1,
            1,
            &mut || true
        ),
        Err(Refusal::Format)
    ));
    let invalid = mapping(b"refs/heads/main", b"refs/notes/commits", None);
    assert!(matches!(
        select(&source, &[invalid], GitHashAlgorithm::Sha1, 1, &mut || true),
        Err(Refusal::DestinationNamespace)
    ));
    let raw_source = reference(b"refs/heads/topic-\xff");
    let raw_destination = reference(b"refs/remotes/origin/topic-\xff");
    let raw = BundleRefMapping {
        source: raw_source.clone(),
        destination: raw_destination.clone(),
        expected_old: None,
    };
    assert_eq!(
        select(
            &BTreeMap::from([(raw_source, a)]),
            &[raw],
            GitHashAlgorithm::Sha1,
            1,
            &mut || true
        )
        .unwrap()
        .refs,
        BTreeMap::from([(raw_destination, a)])
    );
}

#[test]
fn changed_private_object_and_missing_parent_never_produce_a_fast_forward_proof() {
    let format = GitHashAlgorithm::Sha256;
    let (base, original) = commit(format, &[], "base");
    let (tip, tip_object) = commit(format, &[base], "tip");
    let maps = [mapping(b"refs/heads/main", b"refs/heads/main", Some(base))];
    let selected = BTreeMap::from([(reference(b"refs/heads/main"), tip)]);
    let intact = BTreeMap::from([(base, original.clone()), (tip, tip_object.clone())]);
    proof(&maps, &selected, &intact, 8, &mut || true).unwrap();
    let mut changed = intact.clone();
    changed.get_mut(&base).unwrap().body.push(b'!');
    assert!(matches!(
        proof(&maps, &selected, &changed, 8, &mut || true),
        Err(AncestryFailure::Refused(Refusal::ObjectIdentity))
    ));
    assert!(matches!(
        proof(&maps, &selected, &BTreeMap::from([(tip, tip_object)]), 8, &mut || true),
        Err(AncestryFailure::Source(id)) if id == base
    ));
}

#[test]
fn all_mappings_share_one_ancestry_budget_and_final_cancellation_wins() {
    let format = GitHashAlgorithm::Sha1;
    let (base, base_object) = commit(format, &[], "base");
    let (tip, tip_object) = commit(format, &[base], "tip");
    let maps = [
        mapping(b"refs/heads/main", b"refs/heads/a", Some(base)),
        mapping(b"refs/heads/main", b"refs/heads/b", Some(base)),
    ];
    let selected = BTreeMap::from([
        (reference(b"refs/heads/a"), tip),
        (reference(b"refs/heads/b"), tip),
    ]);
    let objects = BTreeMap::from([(base, base_object), (tip, tip_object)]);
    assert!(matches!(
        proof(&maps, &selected, &objects, 5, &mut || true),
        Err(AncestryFailure::Refused(Refusal::WorkLimit))
    ));
    proof(&maps, &selected, &objects, 6, &mut || true).unwrap();
    let polls = Cell::new(0usize);
    proof(&maps, &selected, &objects, 6, &mut || {
        polls.set(polls.get() + 1);
        true
    })
    .unwrap();
    let final_poll = polls.get();
    polls.set(0);
    assert!(matches!(
        proof(&maps, &selected, &objects, 6, &mut || {
            polls.set(polls.get() + 1);
            polls.get() < final_poll
        }),
        Err(AncestryFailure::Refused(Refusal::Cancelled))
    ));
    assert_eq!(polls.get(), final_poll);
    proof(&maps, &selected, &objects, 6, &mut || true).unwrap();
}
