//! Explicit rewrite requests retain exact old-value leases and canonical keys.
use super::*;
use crate::LocalGitFetchUpdatePolicy;

pub(super) fn fetch_forced(
    node: &OneNode,
    source: &Source,
    key: &[u8],
    mappings: &[BundleRefMapping],
) -> Result<AdmissionResult, NodeSourceImportRefusal> {
    node.runtime()
        .block_on(node.fetch_loose_git_directory_with_policy_durable_in(
            &node.import_request_context(None),
            &source.root,
            actor(),
            key,
            mappings,
            LocalGitFetchUpdatePolicy::AllowRewrites,
            None,
        ))
}

#[test]
fn explicit_rewrites_replace_branch_and_tag_atomically_and_survive_source_removal() {
    for format in [GitHashAlgorithm::Sha1, GitHashAlgorithm::Sha256] {
        let scratch = Scratch::new();
        let mut source = Source::new(&scratch, format);
        source.reference(b"refs/tags/release", source.base);
        let mut node = scratch.node(format);
        let initial = [
            mapping(b"refs/heads/main", b"refs/remotes/origin/main", None),
            mapping(b"refs/tags/release", b"refs/tags/release", None),
        ];
        committed(&fetch(&node, &source, b"initial", &initial).unwrap(), 2);
        let before = snapshot(&node);
        let rewritten = source.commit(&[], "independent rewritten history");
        source.reference(b"refs/heads/main", rewritten);
        source.reference(b"refs/tags/release", rewritten);
        let old = source.base.to_string();
        fs::remove_file(source.root.join("objects").join(&old[..2]).join(&old[2..])).unwrap();
        source.objects.remove(&source.base);
        let maps = [
            mapping(
                b"refs/heads/main",
                b"refs/remotes/origin/main",
                Some(source.base),
            ),
            mapping(
                b"refs/tags/release",
                b"refs/tags/release",
                Some(source.base),
            ),
            mapping(b"refs/heads/main", b"refs/heads/review", None),
        ];
        assert!(fetch(&node, &source, b"rewrite", &maps).is_err());
        assert_eq!(snapshot(&node).snapshot().refs, before.snapshot().refs);
        assert!(node.read_git_object(rewritten).is_err());
        let published = fetch_forced(&node, &source, b"rewrite", &maps).unwrap();
        committed(&published, 3);
        let mut reordered = maps.clone();
        reordered.reverse();
        assert_eq!(
            fetch_forced(&node, &source, b"rewrite", &reordered).unwrap(),
            published,
        );
        let descendant = source.commit(&[rewritten], "subsequent fetch");
        source.reference(b"refs/heads/main", descendant);
        committed(
            &fetch(
                &node,
                &source,
                b"advance",
                &[mapping(
                    b"refs/heads/main",
                    b"refs/remotes/origin/main",
                    Some(rewritten),
                )],
            )
            .unwrap(),
            1,
        );
        source.reference(b"refs/heads/main", rewritten);
        assert_eq!(
            fetch_forced(&node, &source, b"rewrite", &maps).unwrap(),
            published
        );
        node.shutdown().unwrap();
        fs::remove_dir_all(&source.root).unwrap();
        node = OneNode::open_existing(scratch.config(format)).unwrap();
        let after = snapshot(&node);
        assert_eq!(
            after.snapshot().refs[&name(b"refs/remotes/origin/main")],
            descendant
        );
        assert_eq!(
            after.snapshot().refs[&name(b"refs/tags/release")],
            rewritten
        );
        assert_eq!(
            after.snapshot().refs[&name(b"refs/heads/review")],
            rewritten
        );
        assert_eq!(after.snapshot().head_target, before.snapshot().head_target);
        assert!(node.read_git_object(rewritten).is_ok());
        assert!(node.read_git_object(source.base).is_ok());
        node.shutdown().unwrap();
    }
}

#[test]
fn rewrite_never_refreshes_a_stale_lease_or_partially_publishes_a_mixed_batch() {
    for format in [GitHashAlgorithm::Sha1, GitHashAlgorithm::Sha256] {
        let scratch = Scratch::new();
        let mut source = Source::new(&scratch, format);
        let node = scratch.node(format);
        committed(
            &fetch(
                &node,
                &source,
                b"initial",
                &[mapping(
                    b"refs/heads/main",
                    b"refs/remotes/origin/main",
                    None,
                )],
            )
            .unwrap(),
            1,
        );
        let advanced = source.commit(&[source.base], "current destination");
        source.reference(b"refs/heads/main", advanced);
        committed(
            &fetch(
                &node,
                &source,
                b"advance",
                &[mapping(
                    b"refs/heads/main",
                    b"refs/remotes/origin/main",
                    Some(source.base),
                )],
            )
            .unwrap(),
            1,
        );
        let rewritten = source.commit(&[], "independent rewrite");
        source.reference(b"refs/heads/main", rewritten);
        let before = snapshot(&node);
        let maps = [
            mapping(
                b"refs/heads/main",
                b"refs/remotes/origin/main",
                Some(source.base),
            ),
            mapping(b"refs/heads/main", b"refs/heads/companion", None),
        ];
        let refused = fetch_forced(&node, &source, b"stale", &maps).unwrap();
        assert_eq!(refused.commands[0], refused.commands[1]);
        assert!(matches!(
            refused.commands[0].terminal.outcome,
            DecisionOutcome::Refused {
                code: RefusalCode::ExpectedOldRefMismatch,
                ..
            }
        ));
        assert_eq!(snapshot(&node).snapshot().refs, before.snapshot().refs);
        assert!(node.read_git_object(rewritten).is_err());
        let mut corrected = maps.clone();
        corrected[0].expected_old = Some(advanced);
        committed(
            &fetch_forced(&node, &source, b"new-exact-lease", &corrected).unwrap(),
            2,
        );
        assert_eq!(
            fetch_forced(&node, &source, b"stale", &maps).unwrap(),
            refused
        );
        node.shutdown().unwrap();
    }
}

#[test]
fn changing_force_under_an_existing_key_is_a_different_request_even_for_identical_refs() {
    for format in [GitHashAlgorithm::Sha1, GitHashAlgorithm::Sha256] {
        for first_forced in [false, true] {
            let scratch = Scratch::new();
            let source = Source::new(&scratch, format);
            let node = scratch.node(format);
            let maps = [mapping(
                b"refs/heads/main",
                b"refs/remotes/origin/main",
                None,
            )];
            let first = if first_forced {
                fetch_forced(&node, &source, b"original", &maps)
            } else {
                fetch(&node, &source, b"original", &maps)
            }
            .unwrap();
            committed(&first, 1);
            let before = snapshot(&node);
            let changed = if first_forced {
                fetch(&node, &source, b"original", &maps)
            } else {
                fetch_forced(&node, &source, b"original", &maps)
            };
            assert!(
                matches!(changed, Err(NodeSourceImportRefusal::Admission(_))),
                "{changed:?}"
            );
            assert_eq!(snapshot(&node).snapshot().refs, before.snapshot().refs);
            assert_eq!(snapshot(&node).basis().id(), before.basis().id());
            let retry = if first_forced {
                fetch_forced(&node, &source, b"original", &maps)
            } else {
                fetch(&node, &source, b"original", &maps)
            }
            .unwrap();
            assert_eq!(retry, first);
            node.shutdown().unwrap();
        }
    }
}
