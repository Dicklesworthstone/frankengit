//! Owned preparation preserves the immutable ref-state transition contract.

use super::*;

fn name(value: &str) -> RefName {
    RefName::try_new(value.as_bytes()).unwrap()
}

fn oid(algorithm: GitHashAlgorithm, byte: u8) -> GitOid {
    match algorithm {
        GitHashAlgorithm::Sha1 => GitOid::Sha1(fgit_types::GitOidSha1::from_bytes([byte; 20])),
        GitHashAlgorithm::Sha256 => {
            GitOid::Sha256(fgit_types::GitOidSha256::from_bytes([byte; 32]))
        }
    }
}

#[test]
fn owned_transitions_preserve_immutable_basis_and_exact_refusal_semantics() {
    for algorithm in [GitHashAlgorithm::Sha1, GitHashAlgorithm::Sha256] {
        let mut initial = (0..1024)
            .map(|index| {
                (
                    name(&format!("refs/heads/inherited-{index:04}")),
                    oid(algorithm, 1),
                )
            })
            .collect::<BTreeMap<_, _>>();
        for key in [
            "refs/heads/main",
            "refs/heads/topic/child",
            "refs/heads/topic-sibling",
            "refs/heads/flat",
        ] {
            initial.insert(name(key), oid(algorithm, 1));
        }
        let before =
            CanonicalRefState::new_with_head_target(initial, name("refs/heads/main")).unwrap();
        let original = encode_body(&before).unwrap();
        let set = |key, byte| (name(key), RefEffect::Set(oid(algorithm, byte)));
        let delete = |key| (name(key), RefEffect::Delete);
        for (changes, refusal) in [
            (vec![], None),
            (vec![set("refs/heads/new", 2)], None),
            (vec![set("refs/heads/inherited-0512", 2)], None),
            (vec![set("refs/heads/inherited-0512", 1)], None),
            (vec![delete("refs/heads/inherited-0512")], None),
            (vec![delete("refs/heads/absent")], None),
            (
                vec![delete("refs/heads/main")],
                Some(RefusalCode::ProtectedRefTransitionDenied),
            ),
            (
                vec![set("refs/heads/topic", 2)],
                Some(RefusalCode::RefNameConflict),
            ),
            (
                vec![set("refs/heads/flat/child", 2)],
                Some(RefusalCode::RefNameConflict),
            ),
            (
                vec![set("refs/heads/new", 2), set("refs/heads/new/child", 2)],
                Some(RefusalCode::RefNameConflict),
            ),
            (
                vec![set("refs/heads/topic", 2), delete("refs/heads/topic/child")],
                None,
            ),
            (
                vec![delete("refs/heads/flat"), set("refs/heads/flat/child", 2)],
                None,
            ),
            (vec![set("refs/heads/topic/other", 2)], None),
            (vec![set("refs/heads/topicx/child", 2)], None),
        ] {
            let changes: BTreeMap<_, _> = changes.into_iter().collect();
            let borrowed = before.apply(&changes);
            let actual = before.clone().into_applied(&changes);
            let mut staging_basis = before.clone();
            // This pointer is only an allocation witness, never an identity or
            // authorization check. Untouched ref-name bytes must be lent to
            // staging, not copied with the whole map for every command.
            let retained = name("refs/heads/inherited-0000");
            let retained_allocation = staging_basis
                .refs()
                .get_key_value(&retained)
                .unwrap()
                .0
                .as_bytes()
                .as_ptr();
            let temporary =
                match crate::ref_staging::RefStateInput::Borrowed(&mut staging_basis, None)
                    .apply(&changes)
                {
                    Ok(prepared) => {
                        assert_eq!(prepared.undo_len(), Some(changes.len()));
                        assert_eq!(
                            prepared
                                .state()
                                .refs()
                                .get_key_value(&retained)
                                .unwrap()
                                .0
                                .as_bytes()
                                .as_ptr(),
                            retained_allocation,
                            "staging must retain untouched name allocations"
                        );
                        Ok(prepared.state().clone())
                    }
                    Err(code) => Err(code),
                };
            assert_eq!(temporary, actual, "temporary/owned transition disagreement");
            assert_eq!(encode_body(&staging_basis).unwrap(), original);
            assert_eq!(
                actual, borrowed,
                "owned/immutable disagreement: {changes:?}"
            );
            assert_eq!(
                encode_body(&before).unwrap(),
                original,
                "borrowed basis changed"
            );
            if let Some(refusal) = refusal {
                assert_eq!(actual, Err(refusal));
                continue;
            }
            // Independent copy-and-apply after-image, including every untouched ref.
            let mut expected = before.refs().clone();
            for (key, effect) in &changes {
                match effect {
                    RefEffect::Set(value) => {
                        expected.insert(key.clone(), *value);
                    }
                    RefEffect::Delete => {
                        expected.remove(key);
                    }
                }
            }
            let expected =
                CanonicalRefState::new_with_head_target(expected, name("refs/heads/main")).unwrap();
            let actual = actual.unwrap();
            assert_eq!(actual, expected);
            assert_eq!(
                encode_body(&actual).unwrap(),
                encode_body(&expected).unwrap()
            );
        }
    }
}

#[test]
fn ref_state_and_deletion_delta_match_generic_canonical_map_bytes() {
    // Compare against the old encoder, independently of the optimized
    // writer and decoder. Length prefixes change order across 255/256.
    let mut refs = BTreeMap::new();
    let mut changes = BTreeMap::new();
    let mut keys = vec![
        name("refs/heads/z"),
        name("refs/heads/a"),
        name("refs/heads/alpha"),
        RefName::try_new(b"refs/heads/\xff").unwrap(),
        name("refs/tags/v1"),
    ];
    for len in [256, 255, fgit_types::MAX_REF_NAME_LEN] {
        let mut bytes = b"refs/heads/".to_vec();
        bytes.resize(len, if len == 255 { b'c' } else { b'b' });
        keys.push(RefName::try_new(&bytes).unwrap());
    }
    for index in 0..=keys.len() {
        let target = name("refs/heads/z");
        let state = CanonicalRefState::new_with_head_target(refs.clone(), target.clone()).unwrap();
        let delta = CanonicalRefDelta {
            changes: changes.clone(),
        };
        let mut old = Encoder::new();
        old.write_canonical_map(
            "ref-state.refs",
            &refs.clone().into_iter().collect::<Vec<_>>(),
            |out, key| out.write_ref_name(key),
            |out, value| {
                out.write_git_oid(value);
                Ok(())
            },
        )
        .unwrap();
        old.write_option(Some(&target), |out, key| out.write_ref_name(key))
            .unwrap();
        let mut current = Encoder::new();
        state.write_payload(&mut current).unwrap();
        assert_eq!(current.as_bytes(), old.as_bytes());

        let mut old = Encoder::new();
        old.write_canonical_map(
            "ref-delta.changes",
            &changes.clone().into_iter().collect::<Vec<_>>(),
            |out, key| out.write_ref_name(key),
            |out, value| {
                out.write_option(value.as_ref(), |out, object| {
                    out.write_git_oid(object);
                    Ok(())
                })
            },
        )
        .unwrap();
        let mut current = Encoder::new();
        delta.write_payload(&mut current).unwrap();
        assert_eq!(current.as_bytes(), old.as_bytes());

        if let Some(key) = keys.get(index) {
            let object = if index.is_multiple_of(2) {
                oid(GitHashAlgorithm::Sha1, 1)
            } else {
                oid(GitHashAlgorithm::Sha256, 2)
            };
            refs.insert(key.clone(), object);
            changes.insert(key.clone(), (!index.is_multiple_of(3)).then_some(object));
        }
    }
}
