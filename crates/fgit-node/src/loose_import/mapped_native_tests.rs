//! Actual local files, private source custody and the embedded authority.
//! No foreign Git process or synthetic authority result is used.
use super::*;
use crate::{LoopbackReceiveSession, NodeConfig, NodeSourceImportRefusal};
use fgit_admission::AdmissionResult;
use fgit_authority::IdempotencyKey;
use fgit_git_object::{LooseObject, ObjectType};
use fgit_pack::full_bundle::fetch::BundleRefMapping;
use fgit_types::{
    DecisionOutcome, DigestAlgorithmId, DigestBytes, HeadGeneration, PrincipalId, RefusalCode,
    RepositoryId, TenantId, TxId,
};
mod prune;
mod rewrites;
mod support;
use support::*;

#[test]
fn mapped_fetch_repeats_from_loose_and_packed_sources_without_replacing_head_or_other_refs() {
    for format in [GitHashAlgorithm::Sha1, GitHashAlgorithm::Sha256] {
        for packed in [false, true] {
            let scratch = Scratch::new();
            let mut source = Source::new(&scratch, format);
            source.reference(b"refs/tags/release", source.base);
            let absent = fgit_crypto::git_object_id(format, ObjectType::Blob, b"not stored");
            source.reference(b"refs/heads/unselected", absent);
            if packed {
                source.pack_all();
            }
            let node = scratch.node(format);
            let initial_head = snapshot(&node).snapshot().head_target.clone();
            let first_maps = [
                mapping(b"refs/heads/main", b"refs/remotes/origin/main", None),
                mapping(b"refs/tags/release", b"refs/tags/release", None),
            ];
            let first = fetch(&node, &source, b"mapped-first", &first_maps).unwrap();
            committed(&first, 2);
            fs::write(
                source.root.join("refs/heads/alias"),
                b"ref: refs/heads/main\n",
            )
            .unwrap();
            let alias_maps = [
                mapping(b"refs/heads/alias", b"refs/remotes/origin/main", None),
                mapping(b"refs/tags/release", b"refs/tags/release", None),
            ];
            assert_eq!(
                fetch(&node, &source, b"mapped-first", &alias_maps).unwrap(),
                first
            );
            let initial = snapshot(&node);
            assert_eq!(initial.snapshot().refs.len(), 2);
            assert_eq!(initial.snapshot().head_target, initial_head);
            assert!(
                !initial
                    .selected_closure()
                    .closure()
                    .objects()
                    .contains(&absent)
            );
            assert!(node.read_git_object(absent).is_err());
            let next = source.commit(&[source.base], "next");
            source.reference(b"refs/heads/main", next);
            let second_maps = [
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
            ];
            let second = fetch(&node, &source, b"mapped-second", &second_maps).unwrap();
            committed(&second, 2);
            assert_eq!(
                snapshot(&node).snapshot().refs[&name(b"refs/remotes/origin/main")],
                next
            );
            let third = source.commit(&[next], "third");
            source.reference(b"refs/heads/main", third);
            committed(
                &fetch(
                    &node,
                    &source,
                    b"mapped-third",
                    &[mapping(
                        b"refs/heads/main",
                        b"refs/remotes/origin/main",
                        Some(next),
                    )],
                )
                .unwrap(),
                1,
            );
            let latest = snapshot(&node).basis().id();
            source.reference(b"refs/heads/main", next);
            node.shutdown().unwrap();
            let mut node = OneNode::open_existing(scratch.config(format)).unwrap();
            node.bring_into_service(HeadGeneration::FIRST).unwrap();
            let mut reversed = second_maps.to_vec();
            reversed.reverse();
            assert_eq!(
                fetch(&node, &source, b"mapped-second", &reversed).unwrap(),
                second
            );
            assert_eq!(snapshot(&node).basis().id(), latest);
            // Changing the selected successor cannot reuse that logical request.
            source.reference(b"refs/heads/main", third);
            assert!(fetch(&node, &source, b"mapped-second", &second_maps).is_err());
            assert_eq!(snapshot(&node).basis().id(), latest);
            fs::remove_dir_all(&source.root).unwrap();
            let final_state = snapshot(&node);
            assert_eq!(
                final_state.snapshot().refs[&name(b"refs/remotes/origin/main")],
                third
            );
            assert_eq!(
                final_state.snapshot().refs[&name(b"refs/tags/release")],
                source.base
            );
            assert_eq!(final_state.snapshot().head_target, initial_head);
            assert_eq!(
                node.read_git_object(source.blob).unwrap().payload(),
                b"original\0binary\n"
            );
            node.shutdown().unwrap();
        }
    }
}

#[test]
fn divergent_history_and_changed_tags_refuse_before_any_candidate_placement() {
    for format in [GitHashAlgorithm::Sha1, GitHashAlgorithm::Sha256] {
        let scratch = Scratch::new();
        let mut source = Source::new(&scratch, format);
        source.reference(b"refs/tags/release", source.base);
        let node = scratch.node(format);
        committed(
            &fetch(
                &node,
                &source,
                b"seed",
                &[
                    mapping(b"refs/heads/main", b"refs/remotes/origin/main", None),
                    mapping(b"refs/tags/release", b"refs/tags/release", None),
                ],
            )
            .unwrap(),
            2,
        );
        let before = snapshot(&node);
        let other = source.commit(&[], "unrelated");
        source.reference(b"refs/heads/main", other);
        let maps = [mapping(
            b"refs/heads/main",
            b"refs/remotes/origin/main",
            Some(source.base),
        )];
        assert!(matches!(
            fetch(&node, &source, b"diverged", &maps),
            Err(NodeSourceImportRefusal::Staging(error))
                if matches!(*error, LooseGitImportRefusal::Fetch { code: RefusalCode::NonFastForwardRefused, .. })
        ));
        assert_eq!(snapshot(&node).basis(), before.basis());
        assert!(node.read_git_object(other).is_err());
        source.reference(b"refs/tags/release", other);
        assert!(matches!(
            fetch(&node, &source, b"tag-replacement", &[
                mapping(b"refs/tags/release", b"refs/tags/release", Some(source.base)),
            ]),
            Err(NodeSourceImportRefusal::Staging(error))
                if matches!(*error, LooseGitImportRefusal::Fetch { code: RefusalCode::NonFastForwardRefused, .. })
        ));
        assert_eq!(snapshot(&node).basis(), before.basis());
        assert!(node.read_git_object(other).is_err());
        let next = source.commit(&[source.base], "permitted descendant");
        source.reference(b"refs/heads/main", next);
        source.reference(b"refs/tags/release", source.base);
        committed(&fetch(&node, &source, b"diverged", &maps).unwrap(), 1);
        assert_eq!(
            snapshot(&node).snapshot().refs[&name(b"refs/remotes/origin/main")],
            next
        );
        node.shutdown().unwrap();
    }
}

#[test]
fn one_stale_destination_refuses_every_mapping_and_recovers_the_original_terminal_decision() {
    for format in [GitHashAlgorithm::Sha1, GitHashAlgorithm::Sha256] {
        let scratch = Scratch::new();
        let mut source = Source::new(&scratch, format);
        let node = scratch.node(format);
        committed(
            &fetch(
                &node,
                &source,
                b"seed",
                &[mapping(
                    b"refs/heads/main",
                    b"refs/remotes/origin/main",
                    None,
                )],
            )
            .unwrap(),
            1,
        );
        let current = source.commit(&[source.base], "current");
        source.reference(b"refs/heads/main", current);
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
        let next = source.commit(&[current], "not yet published");
        source.reference(b"refs/heads/main", next);
        let maps = [
            mapping(
                b"refs/heads/main",
                b"refs/remotes/origin/main",
                Some(source.base),
            ),
            mapping(b"refs/heads/main", b"refs/heads/companion", None),
        ];
        let before = snapshot(&node);
        let refused = fetch(&node, &source, b"atomic-stale", &maps).unwrap();
        assert_eq!(refused.commands.len(), 2);
        assert_eq!(refused.commands[0], refused.commands[1]);
        assert!(matches!(
            refused.commands[0].terminal.outcome,
            DecisionOutcome::Refused {
                code: RefusalCode::ExpectedOldRefMismatch,
                ..
            }
        ));
        assert_eq!(snapshot(&node).snapshot().refs, before.snapshot().refs);
        assert!(node.read_git_object(next).is_err());
        let terminal = snapshot(&node).basis().id();
        assert_eq!(
            fetch(&node, &source, b"atomic-stale", &maps).unwrap(),
            refused
        );
        assert_eq!(snapshot(&node).basis().id(), terminal);
        let valid = [
            mapping(
                b"refs/heads/main",
                b"refs/remotes/origin/main",
                Some(current),
            ),
            mapping(b"refs/heads/main", b"refs/heads/companion", None),
        ];
        committed(
            &fetch(&node, &source, b"atomic-current", &valid).unwrap(),
            2,
        );
        let after = snapshot(&node);
        assert_eq!(
            after.snapshot().refs[&name(b"refs/remotes/origin/main")],
            next
        );
        assert_eq!(after.snapshot().refs[&name(b"refs/heads/companion")], next);
        node.shutdown().unwrap();
    }
}

#[test]
fn current_hidden_and_review_protection_apply_to_mapped_destinations_atomically() {
    use fgit_forge::{
        ExpectedVersion,
        event::protection::{ProtectedBranch, ProtectionCommand, ReviewProtection},
    };
    for format in [GitHashAlgorithm::Sha1, GitHashAlgorithm::Sha256] {
        for hidden in [false, true] {
            let scratch = Scratch::new();
            let source = Source::new(&scratch, format);
            let node = scratch.node(format);
            let denied = if hidden {
                b"refs/remotes/private/main".as_slice()
            } else {
                b"refs/heads/protected"
            };
            let request = node.request_context();
            if hidden {
                let policy = fgit_codec::HiddenRefPolicyBody {
                    rules: vec![b"refs/remotes/private".to_vec()],
                };
                let tx = TxId::from_digest(
                    DigestAlgorithmId::try_new(2).unwrap(),
                    fgit_types::CANONICAL_CODEC_VERSION,
                    DigestBytes::try_new(&[0x77; 32]).unwrap(),
                );
                node.runtime()
                    .block_on(
                        fgit_admission::merge::native::protection::publish_hidden_ref_policy_async(
                            &node.authority,
                            request.authority(),
                            &node.head_key,
                            node.tenant_id,
                            Some(&policy),
                            tx,
                        ),
                    )
                    .unwrap();
            } else {
                let command = ProtectionCommand {
                    expected_version: ExpectedVersion::NewStream,
                    expected_epoch: snapshot(&node).basis().body().policy_epoch,
                    protection: ReviewProtection {
                        ref_policy: None,
                        administrators: vec![actor()],
                        branches: vec![ProtectedBranch {
                            name: name(denied),
                            reviewers: vec![PrincipalId::from_bytes([0xc4; 16])],
                            required_approvals: 1,
                            required_checks: Vec::new(),
                            require_merge_queue: false,
                            required_candidate_checks: Vec::new(),
                            path_reviews: Vec::new(),
                            allowed_merge_methods: Default::default(),
                            approval_survival: Default::default(),
                            require_authenticated_reviewers: false,
                        }],
                    },
                };
                let session = LoopbackReceiveSession::authenticated(
                    actor(),
                    IdempotencyKey::new(b"protect".to_vec()).unwrap(),
                );
                let (_, terminal) = node
                    .runtime()
                    .block_on(node.admit_review_protection_durable_in(
                        &request,
                        &session,
                        &command,
                        fgit_admission::AdmissionLimits::default(),
                    ))
                    .unwrap();
                assert!(matches!(
                    terminal.outcome,
                    DecisionOutcome::Committed { .. }
                ));
            }
            let before = snapshot(&node);
            let maps = [
                mapping(b"refs/heads/main", denied, None),
                mapping(b"refs/heads/main", b"refs/heads/free", None),
            ];
            let refused = fetch(&node, &source, b"denied-map", &maps).unwrap();
            let expected = if hidden {
                RefusalCode::HiddenRefUnauthorized
            } else {
                RefusalCode::ProtectedRefTransitionDenied
            };
            assert_eq!(refused.commands[0], refused.commands[1]);
            assert!(
                matches!(refused.commands[0].terminal.outcome, DecisionOutcome::Refused { code, .. } if code == expected)
            );
            assert_eq!(snapshot(&node).snapshot().refs, before.snapshot().refs);
            assert!(node.read_git_object(source.base).is_err());
            let forced =
                rewrites::fetch_forced(&node, &source, b"denied-forced-map", &maps).unwrap();
            assert!(matches!(forced.commands[0].terminal.outcome,
                    DecisionOutcome::Refused { code, .. } if code == expected));
            assert_eq!(forced.commands[0], forced.commands[1]);
            assert_eq!(snapshot(&node).snapshot().refs, before.snapshot().refs);
            assert!(node.read_git_object(source.base).is_err());
            committed(
                &fetch(
                    &node,
                    &source,
                    b"permitted-map",
                    &[mapping(b"refs/heads/main", b"refs/heads/free", None)],
                )
                .unwrap(),
                1,
            );
            assert_eq!(
                snapshot(&node).snapshot().refs[&name(b"refs/heads/free")],
                source.base
            );
            assert!(!snapshot(&node).snapshot().refs.contains_key(&name(denied)));
            node.shutdown().unwrap();
        }
    }
}

#[test]
fn cancelled_and_byte_limited_mapped_fetches_have_an_unchanged_permitted_retry() {
    for format in [GitHashAlgorithm::Sha1, GitHashAlgorithm::Sha256] {
        let scratch = Scratch::new();
        let source = Source::new(&scratch, format);
        let node = scratch.node(format);
        let maps = [mapping(
            b"refs/heads/main",
            b"refs/remotes/origin/main",
            None,
        )];
        let before = snapshot(&node);
        let cancelled = node.import_request_context(None);
        cancelled.authority().cancel();
        assert!(
            matches!(node.runtime().block_on(node.fetch_loose_git_directory_durable_in(
            &cancelled, &source.root, actor(), b"bounded-retry", &maps,
        )), Err(NodeSourceImportRefusal::Staging(error))
            if matches!(*error, LooseGitImportRefusal::Interrupted { .. }))
        );
        let size: u64 = source
            .objects
            .values()
            .map(|object| object.body.len() as u64)
            .sum();
        let request = node
            .import_request_context_with_byte_limit(None, size - 1)
            .unwrap();
        assert!(
            matches!(node.runtime().block_on(node.fetch_loose_git_directory_with_byte_limit_durable_in(
            &request, &source.root, actor(), b"bounded-retry", &maps, size - 1,
        )), Err(NodeSourceImportRefusal::Staging(error))
            if matches!(*error, LooseGitImportRefusal::TotalObjectBytesExceeded { .. }))
        );
        assert_eq!(snapshot(&node).basis(), before.basis());
        assert!(node.read_git_object(source.base).is_err());
        let request = node
            .import_request_context_with_byte_limit(None, size)
            .unwrap();
        committed(
            &node
                .runtime()
                .block_on(node.fetch_loose_git_directory_with_byte_limit_durable_in(
                    &request,
                    &source.root,
                    actor(),
                    b"bounded-retry",
                    &maps,
                    size,
                ))
                .unwrap(),
            1,
        );
        node.shutdown().unwrap();
    }
}

#[test]
fn complete_source_snapshot_revalidation_detects_unselected_ref_and_head_changes() {
    for format in [GitHashAlgorithm::Sha1, GitHashAlgorithm::Sha256] {
        let scratch = Scratch::new();
        let mut source = Source::new(&scratch, format);
        let other = source.commit(&[], "unselected");
        source.reference(b"refs/heads/other", other);
        let mut live = || true;
        let control = ImportControl::new(&mut live);
        let layout = layout::SourceLayout::resolve(&source.root, &control).unwrap();
        let original = layout
            .read_snapshot(format, MAX_IMPORT_REFS, &control)
            .unwrap();
        let maps = [mapping(
            b"refs/heads/main",
            b"refs/remotes/origin/main",
            None,
        )];
        let selected = fetch::select(&original.refs, &maps, format, 1, &mut || true).unwrap();
        assert_eq!(selected.refs.len(), 1);
        layout
            .revalidate(format, MAX_IMPORT_REFS, &original, &control)
            .unwrap();
        source.reference(b"refs/heads/other", source.base);
        assert!(matches!(
            layout.revalidate(format, MAX_IMPORT_REFS, &original, &control),
            Err(LooseGitImportRefusal::SourceLayoutChanged(_))
        ));
        source.reference(b"refs/heads/other", other);
        layout
            .revalidate(format, MAX_IMPORT_REFS, &original, &control)
            .unwrap();
        let head = RefName::try_new_one_level(b"HEAD").unwrap();
        assert_eq!(original.lookup(&head), Some(source.base));
        fs::write(source.root.join("HEAD"), format!("{}\n", source.base)).unwrap();
        let detached = layout
            .read_snapshot(format, MAX_IMPORT_REFS, &control)
            .unwrap();
        assert_eq!(detached.lookup(&head), original.lookup(&head));
        assert!(matches!(
            layout.revalidate(format, MAX_IMPORT_REFS, &original, &control),
            Err(LooseGitImportRefusal::SourceLayoutChanged(_))
        ));
        fs::write(source.root.join("HEAD"), format!("{other}\n")).unwrap();
        assert!(matches!(
            layout.revalidate(format, MAX_IMPORT_REFS, &detached, &control),
            Err(LooseGitImportRefusal::SourceLayoutChanged(_))
        ));
        fs::write(source.root.join("HEAD"), b"ref: refs/heads/other\n").unwrap();
        assert!(matches!(
            layout.revalidate(format, MAX_IMPORT_REFS, &original, &control),
            Err(LooseGitImportRefusal::SourceLayoutChanged(_))
        ));
    }
}

#[test]
fn mapped_branch_target_kind_is_checked_before_placement_with_a_tag_twin() {
    for format in [GitHashAlgorithm::Sha1, GitHashAlgorithm::Sha256] {
        let scratch = Scratch::new();
        let source = Source::new(&scratch, format);
        source.reference(b"refs/tags/blob", source.blob);
        let node = scratch.node(format);
        let before = snapshot(&node);
        assert!(
            fetch(
                &node,
                &source,
                b"blob-branch",
                &[mapping(
                    b"refs/tags/blob",
                    b"refs/remotes/origin/blob",
                    None
                ),]
            )
            .is_err()
        );
        assert_eq!(snapshot(&node).basis(), before.basis());
        assert!(node.read_git_object(source.blob).is_err());
        let duplicate = [
            mapping(b"refs/heads/main", b"refs/heads/same", None),
            mapping(b"refs/tags/blob", b"refs/heads/same", None),
        ];
        assert!(matches!(fetch(&node, &source, b"duplicate", &duplicate),
            Err(NodeSourceImportRefusal::Staging(error))
                if matches!(*error, LooseGitImportRefusal::Fetch { code: RefusalCode::RefNameInvalid, .. })));
        assert_eq!(snapshot(&node).basis(), before.basis());
        committed(
            &fetch(
                &node,
                &source,
                b"blob-tag",
                &[mapping(b"refs/tags/blob", b"refs/tags/blob", None)],
            )
            .unwrap(),
            1,
        );
        assert_eq!(
            snapshot(&node).snapshot().refs[&name(b"refs/tags/blob")],
            source.blob
        );
        node.shutdown().unwrap();
    }
}
